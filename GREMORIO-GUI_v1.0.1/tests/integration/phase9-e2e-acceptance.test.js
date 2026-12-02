import { describe, it, assert, assertEqual } from '../test-harness.js';
import { PERSISTENCE_STORAGE_KEY } from '../../src/infrastructure/storage/local-persistence.js';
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
import { mountNetconfigApp } from '../../src/ui/app-controller.js';
import { auditConfigurationIr } from '../../src/core/audit/audit-engine.js';

function createMemoryStorage() {
    const map = new Map();
    return {
        getItem(k) { return map.has(k) ? map.get(k) : null; },
        setItem(k, v) { map.set(k, String(v)); },
        removeItem(k) { map.delete(k); }
    };
}

describe('Suite de Aceptación Final v1.0 — Fase 9 (18 flujos E2E + Seguridad extrema)', () => {
    it('valida los 18 flujos funcionales de extremo a extremo para Cisco IOS 15.x y MikroTik RouterOS 7.x con reimportación y limpieza', async () => {
        const host = document.createElement('div');
        document.body.appendChild(host);
        const memStorage = createMemoryStorage();
        let app;

        try {
            // 1. Inicio de aplicación y carga de capacidades (22 totales, 0 verificadas)
            app = await mountNetconfigApp(host, {
                capabilityUrls: [
                    '../data/capabilities/cisco-ios-15.json',
                    '../data/capabilities/mikrotik-ros-7.json'
                ],
                storage: memStorage
            });
            assertEqual(app.store.getState().matricesLoaded, true);
            assertEqual(app.store.getState().capabilitiesCatalog.length, 22);
            const verifiedTotal = app.store.getState().vendorProfiles.reduce((acc, p) => acc + p.stats.verifiedCount, 0);
            assertEqual(verifiedTotal, 0);

            // 2 y 4. Construcción guiada Cisco IOS + bloqueo correcto de GenerationGate
            app.navigate('builder');
            host.querySelector('#builder-label').value = 'P9-Builder-Cisco';
            host.querySelector('#builder-label').dispatchEvent(new Event('input'));
            host.querySelector('#builder-submit-btn').click();
            assert(host.textContent.includes('GenerationGate bloqueó la generación CLI'), 'F2/F4 Cisco gate block');
            const builtCiscoRec = app.store.getState().documents[0];
            assertEqual(builtCiscoRec.vendor, 'cisco');

            // 14 & 17. Exportar IR JSON construida desde Builder y reimportarla vía Importador JSON
            const exportedBuiltIr = exportIrDocumentControlled(builtCiscoRec.document, {
                triggerDownload: false,
                revokeDelayMs: 5000
            });
            assertEqual(exportedBuiltIr.ok, true);

            // 3 y 4. Construcción guiada MikroTik RouterOS + bloqueo de GenerationGate
            const vendorSel = host.querySelector('#builder-vendor');
            vendorSel.value = 'mikrotik';
            vendorSel.dispatchEvent(new Event('change'));
            host.querySelector('#builder-label').value = 'P9-Builder-MikroTik';
            host.querySelector('#builder-label').dispatchEvent(new Event('input'));
            host.querySelector('#builder-submit-btn').click();
            assert(host.textContent.includes('GenerationGate bloqueó la generación CLI'), 'F3/F4 MikroTik gate block');
            assertEqual(app.store.getState().documents[0].vendor, 'mikrotik');

            // 5, 8, 9. Importación CLI Cisco con líneas desconocidas, truncamiento y múltiples formatos de secretos
            app.navigate('importer');
            const secretSamples = [
                'P9EnableSecret!99',
                'P9UserSecret!88',
                'P9SnmpCommSecret77!',
                'P9RadSharedSecret66!',
                'ghp_p9TokenTest1234567890abcdef',
                'P9PemPrivateKeyLineAbcdef123456'
            ];
            const ciscoCliRaw = [
                'version 15.5',
                'hostname P9-CORE-IOS',
                `enable algorithm-type md5 secret ${secretSamples[0]}`,
                `username secops privilege 15 algorithm-type sha256 secret ${secretSamples[1]}`,
                'ip ssh version 1',
                'ip http server',
                'line vty 0 4',
                ' transport input telnet ssh',
                '!',
                `snmp-server community ${secretSamples[2]} RW`,
                `radius-server host 10.10.10.5 key ${secretSamples[3]}`,
                `banner motd ^Token ${secretSamples[4]}^`,
                '-----BEGIN RSA PRIVATE KEY-----',
                secretSamples[5],
                '-----END RSA PRIVATE KEY-----',
                'router eigrp 100',
                '--More--'
            ].join('\n');

            host.querySelector('#imp-label').value = 'P9-Import-Cisco-Truncated';
            host.querySelector('#imp-label').dispatchEvent(new Event('input'));
            host.querySelector('#imp-mode').value = 'full';
            host.querySelector('#imp-mode').dispatchEvent(new Event('change'));
            host.querySelector('#imp-textarea').value = ciscoCliRaw;
            host.querySelector('#imp-textarea').dispatchEvent(new Event('input'));
            host.querySelector('#imp-submit-btn').click();

            const ciscoImportedRec = app.store.getState().documents.find((d) => d.label === 'P9-Import-Cisco-Truncated');
            assert(ciscoImportedRec !== undefined, 'F5 cisco imported');
            assertEqual(ciscoImportedRec.completeness, 'truncated');
            assert(ciscoImportedRec.document.unrecognizedLines.some((u) => u.redactedText.includes('router eigrp 100')), 'F8 unrecognized kept');

            // 6. Importación CLI MikroTik /export con continuación \ y disabled omitido
            host.querySelector('#imp-vendor').value = 'mikrotik';
            host.querySelector('#imp-vendor').dispatchEvent(new Event('change'));
            host.querySelector('#imp-label').value = 'P9-Import-MikroTik';
            host.querySelector('#imp-label').dispatchEvent(new Event('input'));
            host.querySelector('#imp-textarea').value = [
                '# by RouterOS 7.16',
                '/ip ssh set strong-crypto=no',
                '/ip service set telnet disabled=no',
                '/ip service set ssh address=10.0.0.0/24',
                '/snmp community add name=pubtest security=none \\',
                '    authentication-password="P9MtSnmpAuth!55"',
                '/routing ospf instance add name=default'
            ].join('\n');
            host.querySelector('#imp-textarea').dispatchEvent(new Event('input'));
            host.querySelector('#imp-submit-btn').click();

            const mtImportedRec = app.store.getState().documents.find((d) => d.label === 'P9-Import-MikroTik');
            assert(mtImportedRec !== undefined, 'F6 mikrotik imported');
            const mtSshSvc = mtImportedRec.document.sections.managementAccess.ipServices.value.find((s) => s.name === 'ssh');
            assertEqual(mtSshSvc.disabled, null);

            // 7 y 17. Reimportación de JSON IR exportado previamente en paso 14
            host.querySelector('#imp-kind').value = 'json';
            host.querySelector('#imp-kind').dispatchEvent(new Event('change'));
            host.querySelector('#imp-label').value = 'P9-Reimported-IR';
            host.querySelector('#imp-label').dispatchEvent(new Event('input'));
            host.querySelector('#imp-textarea').value = exportedBuiltIr.value.previewText;
            host.querySelector('#imp-textarea').dispatchEvent(new Event('input'));
            host.querySelector('#imp-submit-btn').click();

            const reimportedRec = app.store.getState().documents.find((d) => d.label === 'P9-Reimported-IR');
            assert(reimportedRec !== undefined, 'F7/F17 reimported');
            assertEqual(reimportedRec.vendor, 'cisco');

            // 10 y 11. Auditoría de configuraciones (Cisco y MikroTik), filtros y detalle
            app.navigate('audit');
            host.querySelector('#audit-ir-select').value = mtImportedRec.id;
            host.querySelector('#audit-ir-select').dispatchEvent(new Event('change'));
            host.querySelector('#audit-run-btn').click();
            assert(host.textContent.includes('MT-ROS7-MGMT-002'), 'F10 MT audit');

            // Auditar Cisco truncada + filtrar + detalle
            host.querySelector('#audit-ir-select').value = ciscoImportedRec.id;
            host.querySelector('#audit-ir-select').dispatchEvent(new Event('change'));
            host.querySelector('#audit-run-btn').click();

            const auditStatusFilter = host.querySelector('#audit-filter-status');
            auditStatusFilter.value = 'fail';
            auditStatusFilter.dispatchEvent(new Event('change'));
            assert(host.querySelectorAll('#audit-findings-table tbody tr').length >= 3, 'F11 audit fail filter');

            // 15. Exportación Auditoría JSON y TXT sin secretos
            const lastAudit = app.store.getState().lastAuditReport;
            const p9AuditJson = exportContentControlled({
                content: prepareAuditJsonExport(lastAudit),
                mimeType: 'application/json;charset=utf-8',
                filename: buildExportFilename('audit', { vendor: 'cisco', irId: lastAudit.irId, ext: 'json' }),
                triggerDownload: false
            });
            const p9AuditTxt = exportContentControlled({
                content: formatAuditReportAsText(lastAudit),
                mimeType: 'text/plain;charset=utf-8',
                filename: buildExportFilename('audit', { vendor: 'cisco', irId: lastAudit.irId, ext: 'txt' }),
                triggerDownload: false
            });
            assertEqual(p9AuditJson.ok, true);
            assertEqual(p9AuditTxt.ok, true);

            // 12 y 13. Comparación entre Cisco truncada insegura (A) y Cisco reimportada endurecida (B) + rechazo cross-vendor
            app.navigate('comparator');
            host.querySelector('#cmp-base-select').value = ciscoImportedRec.id;
            host.querySelector('#cmp-base-select').dispatchEvent(new Event('change'));
            host.querySelector('#cmp-target-select').value = mtImportedRec.id;
            host.querySelector('#cmp-target-select').dispatchEvent(new Event('change'));
            host.querySelector('#cmp-run-btn').click();
            assert(host.textContent.includes('NCA_CMP_PLATFORM_MISMATCH'), 'F12 cross-vendor rejected');

            host.querySelector('#cmp-target-select').value = reimportedRec.id;
            host.querySelector('#cmp-target-select').dispatchEvent(new Event('change'));
            host.querySelector('#cmp-run-btn').click();
            assert(host.querySelector('#cmp-diff-table') !== null, 'F12/F13 diff rendered');

            // 16. Exportación Comparación JSON y TXT
            const lastCmp = app.store.getState().lastComparisonResult;
            const p9CmpJson = exportContentControlled({
                content: prepareComparisonJsonExport(lastCmp),
                mimeType: 'application/json;charset=utf-8',
                filename: buildExportFilename('compare', { vendor: 'cisco', irId: ciscoImportedRec.id, targetId: reimportedRec.id, ext: 'json' }),
                triggerDownload: false
            });
            const p9CmpTxt = exportContentControlled({
                content: formatComparisonReportAsText(lastCmp),
                mimeType: 'text/plain;charset=utf-8',
                filename: buildExportFilename('compare', { vendor: 'cisco', irId: ciscoImportedRec.id, targetId: reimportedRec.id, ext: 'txt' }),
                triggerDownload: false
            });
            assertEqual(p9CmpJson.ok, true);
            assertEqual(p9CmpTxt.ok, true);

            // Verificación de auditoría sobre la IR reimportada
            const reAudit = auditConfigurationIr(reimportedRec.document, {
                capabilityRegistry: app.store.getState().capabilityRegistry
            });
            assertEqual(reAudit.ok, true);

            // 4 (Seguridad). Ningún secreto debe sobrevivir en DOM, store, localStorage ni exportaciones
            const dumpAll = [
                host.textContent,
                JSON.stringify(app.store.getState().documents),
                JSON.stringify(app.store.getState().activityLog),
                exportedBuiltIr.value.previewText,
                p9AuditJson.value.previewText,
                p9AuditTxt.value.previewText,
                p9CmpJson.value.previewText,
                p9CmpTxt.value.previewText
            ].join('\n');

            for (const sec of [...secretSamples, 'P9MtSnmpAuth!55']) {
                assert(!dumpAll.includes(sec), `Secret leaked in Phase 9 E2E: ${sec}`);
            }

            // 18. Configuración, tema, consentimiento opcional, borrado de preferencias y limpieza de sesión + ObjectURLs
            app.navigate('settings');
            host.querySelector('#settings-theme-select').value = 'light';
            host.querySelector('#settings-theme-select').dispatchEvent(new Event('change'));
            assertEqual(document.documentElement.getAttribute('data-theme'), 'light');

            const cBox = host.querySelector('#settings-consent-checkbox');
            cBox.checked = true;
            cBox.dispatchEvent(new Event('change'));
            assert(memStorage.getItem(PERSISTENCE_STORAGE_KEY) !== null);

            host.querySelector('#settings-clear-prefs-btn').click();
            assertEqual(memStorage.getItem(PERSISTENCE_STORAGE_KEY), null);

            host.querySelector('#settings-clear-session-btn').click();
            assertEqual(app.store.getState().documents.length, 0);

            revokeAllPendingExportUrls();
            assertEqual(getPendingExportUrlCount(), 0);
        } finally {
            revokeAllPendingExportUrls();
            if (app) app.destroy();
            host.remove();
            document.documentElement.setAttribute('data-theme', 'dark');
        }
    });
});
