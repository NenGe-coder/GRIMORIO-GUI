import { describe, it, assert, assertEqual } from '../test-harness.js';
import { ERROR_CODES } from '../../src/core/common/errors.js';
import { REDACTED_MARKER } from '../../src/core/ir/ir-schema.js';
import {
    PERSISTENCE_STORAGE_KEY,
    createLocalPreferencesStore
} from '../../src/infrastructure/storage/local-persistence.js';
import {
    exportContentControlled,
    formatAuditReportAsText,
    formatComparisonReportAsText
} from '../../src/infrastructure/export/file-exporter.js';
import { mountNetconfigApp } from '../../src/ui/app-controller.js';

function createMemoryStorage() {
    const map = new Map();
    return {
        getItem(k) { return map.has(k) ? map.get(k) : null; },
        setItem(k, v) { map.set(k, String(v)); },
        removeItem(k) { map.delete(k); },
        dump() { return Object.fromEntries(map.entries()); }
    };
}

describe('UI Infrastructure — Persistencia opcional, Exportador y Shell (Fase 7)', () => {
    it('desactiva localStorage por defecto, requiere consentimiento y nunca guarda secretos', () => {
        const memStorage = createMemoryStorage();
        const store = createLocalPreferencesStore(memStorage);

        assertEqual(store.getState().consented, false);
        assertEqual(store.getState().theme, 'dark');

        // Sin consentimiento, cambiar tema no escribe en localStorage
        const t1 = store.setTheme('light');
        assertEqual(t1.ok, true);
        assertEqual(memStorage.getItem(PERSISTENCE_STORAGE_KEY), null);

        // Tema inválido rechazado
        const badTheme = store.setTheme('neon');
        assertEqual(badTheme.ok, false);
        assertEqual(badTheme.errors[0].code, ERROR_CODES.INVALID_TYPE);

        // Con consentimiento explícito, persiste únicamente esquema, consentimiento y tema
        const c1 = store.setConsent(true);
        assertEqual(c1.ok, true);
        const saved = JSON.parse(memStorage.getItem(PERSISTENCE_STORAGE_KEY));
        assertEqual(saved.consented, true);
        assertEqual(saved.theme, 'light');
        assertEqual(Object.keys(saved).length, 3);

        // Limpiar borra storage y revoca consentimiento
        store.clear();
        assertEqual(store.getState().consented, false);
        assertEqual(memStorage.getItem(PERSISTENCE_STORAGE_KEY), null);
    });

    it('exporta JSON/TXT redactando secretos residuales y saneando nombres de archivo', () => {
        const leakJson = {
            irId: 'exp-1',
            enableSecret: 'PlainSecretShouldNotExport!',
            nested: { token: 'ghp_1234567890abcdef123456' }
        };

        const jsonRes = exportContentControlled({
            content: leakJson,
            mimeType: 'application/json;charset=utf-8',
            filename: '../unsafe/name?.json',
            triggerDownload: false,
            revokeDelayMs: 0
        });
        assertEqual(jsonRes.ok, true);
        assert(!jsonRes.value.previewText.includes('PlainSecretShouldNotExport!'));
        assert(!jsonRes.value.previewText.includes('ghp_1234567890abcdef123456'));
        assert(jsonRes.value.previewText.includes(REDACTED_MARKER));
        assert(!jsonRes.value.filename.includes('/'));

        const txtAudit = formatAuditReportAsText({
            irId: 'r1',
            targetProfile: { vendor: 'cisco', osFamily: 'ios', osVersion: '15.5(1)S' },
            completeness: 'partial',
            summary: {
                byStatus: { fail: 1, 'not-evaluable': 2, 'not-applicable': 0, pass: 0 },
                capabilityVerification: { verifiedCapabilitiesCount: 0, provisionalFindingsCount: 3 }
            },
            integrityWarnings: ['Advertencia de prueba'],
            findings: [
                {
                    ruleId: 'R-1',
                    severity: 'critical',
                    status: 'fail',
                    observedState: 'non-compliant',
                    capabilityStatus: 'provisional',
                    capabilityVerified: false,
                    title: 'HTTP activo',
                    affectedField: 'managementAccess.httpEnabled',
                    justification: 'ip http server detectado',
                    recommendation: 'Deshabilitar'
                }
            ]
        });
        assert(txtAudit.includes('[R-1]'));

        const txtCmp = formatComparisonReportAsText({
            platform: { vendor: 'cisco', osFamily: 'ios' },
            baselineMeta: { irId: 'a', osVersion: '15.5(1)S', completeness: 'partial' },
            targetMeta: { irId: 'b', osVersion: '15.5(1)S', completeness: 'partial' },
            summary: { totalItems: 1, byChangeType: { modified: 1, added: 0, removed: 0, 'not-comparable': 0, unchanged: 0 } },
            integrityWarnings: ['Warn'],
            differences: [{ canonicalPath: 'managementAccess.httpEnabled', changeType: 'modified', certainty: 'uncertain', securityImpact: 'high', securityDirection: 'hardening', explanation: 'HTTP deshabilitado' }]
        });
        assert(txtCmp.includes('hardening'));
    });

    it('monta el shell, navega por teclado, alterna tema claro/oscuro y controla menú móvil', async () => {
        const host = document.createElement('div');
        document.body.appendChild(host);
        const memStorage = createMemoryStorage();
        let app;

        try {
            app = await mountNetconfigApp(host, {
                skipInitialLoad: true,
                storage: memStorage
            });

            // Tema inicial oscuro y cambio a claro
            assertEqual(host.getAttribute('data-theme'), 'dark');
            host.querySelector('#theme-toggle-btn').click();
            assertEqual(host.getAttribute('data-theme'), 'light');

            // Menú móvil abre con botón y cierra con Escape
            const menuBtn = host.querySelector('#mobile-menu-toggle');
            menuBtn.click();
            assert(host.querySelector('#app-sidebar').classList.contains('is-open'));
            host.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
            assert(!host.querySelector('#app-sidebar').classList.contains('is-open'));

            // Navegación entre las 6 pantallas principales
            for (const viewId of ['builder', 'importer', 'audit', 'comparator', 'settings', 'dashboard']) {
                const navBtn = host.querySelector(`[data-view="${viewId}"]`);
                assert(navBtn !== null);
                navBtn.click();
                assertEqual(app.store.getState().activeView, viewId);
            }
        } finally {
            if (app) app.destroy();
            host.remove();
            document.documentElement.setAttribute('data-theme', 'dark');
        }
    });
});
