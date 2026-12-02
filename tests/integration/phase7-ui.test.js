import { describe, it, assert, assertEqual } from '../test-harness.js';
import { PERSISTENCE_STORAGE_KEY } from '../../src/infrastructure/storage/local-persistence.js';
import { mountNetconfigApp } from '../../src/ui/app-controller.js';

function createMemoryStorage() {
    const map = new Map();
    return {
        getItem(k) { return map.has(k) ? map.get(k) : null; },
        setItem(k, v) { map.set(k, String(v)); },
        removeItem(k) { map.delete(k); }
    };
}

describe('Suite integral Fase 7: Flujo completo de Interfaz Gráfica con motores reales', () => {
    it('integra Dashboard, Constructor+GenerationGate, Importador+SecretRedactor, Auditoría, Comparador y Configuración', async () => {
        const host = document.createElement('div');
        document.body.appendChild(host);
        const memStorage = createMemoryStorage();
        let app;

        try {
            app = await mountNetconfigApp(host, {
                capabilityUrls: [
                    '../data/capabilities/cisco-ios-15.json',
                    '../data/capabilities/mikrotik-ros-7.json'
                ],
                storage: memStorage
            });

            // 1. Dashboard: matrices reales cargadas (0 verificadas)
            assertEqual(app.store.getState().matricesLoaded, true);
            assertEqual(app.store.getState().capabilitiesCatalog.length, 22);
            assert(host.textContent.includes('GenerationGate mantiene bloqueada la generación automática'), 'step-1 dashboard banner');

            // 2. Constructor guiado: construir IR Cisco y comprobar bloqueo de GenerationGate
            app.navigate('builder');
            const submitBuilderBtn = host.querySelector('#builder-submit-btn');
            assert(submitBuilderBtn !== null, 'step-2 submitBuilderBtn');
            submitBuilderBtn.click();

            assert(host.textContent.includes('GenerationGate bloqueó la generación CLI'), 'step-2 gate block banner');
            assert(host.querySelector('#builder-ir-preview') !== null, 'step-2 ir preview');
            assertEqual(app.store.getState().documents.length, 1);

            // Cambio dinámico de formulario a MikroTik en Constructor
            const bVendor = host.querySelector('#builder-vendor');
            bVendor.value = 'mikrotik';
            bVendor.dispatchEvent(new Event('change'));
            assert(host.querySelector('#mt-ssh-crypto') !== null, 'step-2 mt field');

            // 3. Importador: probar entrada inválida y luego dos CLI Cisco (insegura vs endurecida) con secretos
            app.navigate('importer');
            const impText = host.querySelector('#imp-textarea');
            impText.value = 'invalid random text not cisco';
            impText.dispatchEvent(new Event('input'));
            host.querySelector('#imp-submit-btn').click();
            assert(host.textContent.includes('Errores durante la importación controlada'), 'step-3 invalid error');

            // Importar CLI insegura (A) con secretos crudos y línea no reconocida
            host.querySelector('#imp-label').value = 'Cisco-Base-Insegura';
            host.querySelector('#imp-label').dispatchEvent(new Event('input'));
            host.querySelector('#imp-textarea').value = [
                'version 15.5',
                'hostname R-UI-01',
                'enable algorithm-type md5 secret SecretUiBase99!',
                'ip ssh version 1',
                'ip http server',
                'line vty 0 4',
                ' transport input telnet ssh',
                '!',
                'router ospf 1'
            ].join('\n');
            host.querySelector('#imp-textarea').dispatchEvent(new Event('input'));
            host.querySelector('#imp-submit-btn').click();

            assertEqual(app.store.getState().documents.length, 2);
            assert(!host.textContent.includes('SecretUiBase99!'), 'step-3 no secret A');
            assert(host.textContent.includes('router ospf 1'), 'step-3 unrecognized A');

            // Importar CLI endurecida (B)
            host.querySelector('#imp-label').value = 'Cisco-Target-Endurecida';
            host.querySelector('#imp-label').dispatchEvent(new Event('input'));
            host.querySelector('#imp-textarea').value = [
                'version 15.5',
                'hostname R-UI-01',
                'enable algorithm-type scrypt secret SecretUiHardened88!',
                'ip ssh version 2',
                'no ip http server',
                'line vty 0 4',
                ' transport input ssh',
                '!'
            ].join('\n');
            host.querySelector('#imp-textarea').dispatchEvent(new Event('input'));
            host.querySelector('#imp-submit-btn').click();

            assertEqual(app.store.getState().documents.length, 3);
            assert(!host.textContent.includes('SecretUiHardened88!'), 'step-3 no secret B');

            // 4. Auditoría: seleccionar la config insegura, ejecutar, filtrar y abrir detalle por teclado
            const insecureRecord = app.store.getState().documents.find((d) => d.label === 'Cisco-Base-Insegura');
            assert(insecureRecord !== undefined, 'step-4 insecureRecord found');
            app.navigate('audit');
            const auditSel = host.querySelector('#audit-ir-select');
            auditSel.value = insecureRecord.id;
            auditSel.dispatchEvent(new Event('change'));
            host.querySelector('#audit-run-btn').click();

            assert(host.querySelector('#audit-findings-table') !== null, 'step-4 audit table');
            assert(host.textContent.includes('CISCO-IOS-MGMT-003'), 'step-4 rule MGMT-003');

            // Filtro por severidad critical
            const sevSel = host.querySelector('#audit-filter-severity');
            sevSel.value = 'critical';
            sevSel.dispatchEvent(new Event('change'));
            const filteredRows = host.querySelectorAll('#audit-findings-table tbody tr');
            assert(filteredRows.length >= 2, 'step-4 filtered rows >= 2');

            // Activar fila con Enter y verificar panel de detalle sin secretos
            filteredRows[0].dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
            const detailPanel = host.querySelector('#audit-detail-panel');
            assert(detailPanel !== null, 'step-4 detail panel');
            assert(!detailPanel.textContent.includes('SecretUiBase99!'), 'step-4 detail no secret');

            // 5. Comparador: comparar Base Insegura (A) vs Target Endurecida (B)
            const hardenedRecord = app.store.getState().documents.find((d) => d.label === 'Cisco-Target-Endurecida');
            app.navigate('comparator');
            const baseSel = host.querySelector('#cmp-base-select');
            const targetSel = host.querySelector('#cmp-target-select');
            baseSel.value = insecureRecord.id;
            baseSel.dispatchEvent(new Event('change'));
            targetSel.value = hardenedRecord.id;
            targetSel.dispatchEvent(new Event('change'));
            host.querySelector('#cmp-run-btn').click();

            const diffTable = host.querySelector('#cmp-diff-table');
            assert(diffTable !== null, 'step-5 diff table');
            assert(diffTable.textContent.includes('hardening'), 'step-5 hardening');
            assert(!diffTable.textContent.includes('SecretUiBase99!'), 'step-5 no secret A');
            assert(!diffTable.textContent.includes('SecretUiHardened88!'), 'step-5 no secret B');

            // 6. Configuración y Ayuda: consentimiento opcional localStorage sin guardar secretos
            app.navigate('settings');
            const consentBox = host.querySelector('#settings-consent-checkbox');
            consentBox.checked = true;
            consentBox.dispatchEvent(new Event('change'));
            const persisted = memStorage.getItem(PERSISTENCE_STORAGE_KEY);
            assert(persisted !== null, 'step-6 persisted');
            assert(!persisted.includes('SecretUiBase99!'), 'step-6 no secret');
            assert(!persisted.includes('Cisco-Base-Insegura'), 'step-6 no config label');
        } finally {
            if (app) app.destroy();
            host.remove();
            document.documentElement.setAttribute('data-theme', 'dark');
        }
    });
});
