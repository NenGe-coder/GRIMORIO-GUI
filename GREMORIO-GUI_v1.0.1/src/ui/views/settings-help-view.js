import { OPERATIONAL_LIMITS, PROVISIONAL_LIMITS_META } from '../../core/common/limits.js';
import { IR_SCHEMA_VERSION } from '../../core/ir/ir-schema.js';
import { clearElement, createAlertBox, createBadge, el } from '../utils/dom-helpers.js';

/**
 * Vista de Configuración, Capacidades Reales, Limitaciones y Ayuda Contextual.
 */
export function renderSettingsHelpView(container, { store, prefsStore, onThemeChange }) {
    function draw() {
        clearElement(container);
        const st = store.getState();
        const prefs = prefsStore.getState();

        const header = el(
            'div',
            { className: 'view-header' },
            el('span', { className: 'view-kicker', text: 'NENGEBIT:TELECOM · TRANSPARENCIA TÉCNICA' }),
            el('h2', { className: 'view-title', text: 'Configuración, Capacidades y Ayuda' }),
            el('p', {
                className: 'view-subtitle',
                text: `GRIMORIO GUI · IR ${IR_SCHEMA_VERSION} · Ejecución exclusivamente local en navegador sin backend ni conexión a dispositivos.`
            })
        );

        const themeSelect = el(
            'select',
            { id: 'settings-theme-select', className: 'form-control' },
            el('option', { value: 'dark', text: 'Oscuro (recomendado operación NOC)' }),
            el('option', { value: 'light', text: 'Claro (alto contraste)' })
        );
        themeSelect.value = prefs.theme;
        themeSelect.addEventListener('change', () => {
            onThemeChange(themeSelect.value);
            draw();
        });

        const consentCheck = el('input', {
            id: 'settings-consent-checkbox',
            type: 'checkbox'
        });
        consentCheck.checked = prefs.consented;
        consentCheck.addEventListener('change', () => {
            prefsStore.setConsent(consentCheck.checked);
            draw();
        });

        const prefsCard = el(
            'section',
            { className: 'card section-card' },
            el('h3', { className: 'section-title', text: 'Preferencias y persistencia local opcional' }),
            el(
                'div',
                { className: 'form-grid' },
                el('div', { className: 'form-field' }, el('label', { forId: 'settings-theme-select', className: 'form-label', text: 'Tema visual' }), themeSelect),
                el(
                    'div',
                    { className: 'form-field form-field--checkbox' },
                    el('label', { forId: 'settings-consent-checkbox', className: 'checkbox-label' }, consentCheck, el('span', { text: 'Autorizar localStorage solo para recordar el tema visual (desactivado por defecto; nunca guarda secretos ni configuraciones).' }))
                )
            ),
            el(
                'div',
                { className: 'action-row' },
                el('button', {
                    id: 'settings-clear-prefs-btn',
                    type: 'button',
                    className: 'btn btn--ghost',
                    text: 'Borrar preferencias guardadas',
                    onClick: () => {
                        prefsStore.clear();
                        draw();
                    }
                }),
                el('button', {
                    id: 'settings-clear-session-btn',
                    type: 'button',
                    className: 'btn btn--secondary',
                    text: 'Limpiar configuraciones en sesión',
                    onClick: () => {
                        store.clearSessionDocuments();
                        draw();
                    }
                })
            )
        );

        const capRows = st.capabilitiesCatalog.map((cap) => {
            const firstRef = Array.isArray(cap.docReferences) && cap.docReferences[0] ? cap.docReferences[0] : null;
            const hasSafeUrl = firstRef && typeof firstRef.officialUrl === 'string' && /^https:\/\//i.test(firstRef.officialUrl);
            return el(
                'tr',
                {},
                el('td', { text: `${cap.vendor}/${cap.osFamily}` }),
                el('td', { className: 'mono-cell', text: cap.capabilityId }),
                el('td', { text: cap.osVersionConstraint }),
                el('td', {}, createBadge(cap.normalizedStatus, cap.normalizedStatus === 'verified' ? 'pass' : (cap.normalizedStatus === 'unknown' ? 'unknown' : 'provisional'))),
                el('td', { className: 'mono-cell', text: cap.validatedVersion || 'null' }),
                el(
                    'td',
                    {},
                    hasSafeUrl
                        ? el('a', {
                            className: 'ext-link',
                            text: firstRef.sectionOrCommand,
                            attrs: { href: firstRef.officialUrl, target: '_blank', rel: 'noopener noreferrer' }
                        })
                        : el('span', { className: 'muted-note', text: firstRef ? firstRef.sourceVerification : 'sin enlace' })
                )
            );
        });

        const capsCard = el(
            'section',
            { className: 'card section-card' },
            el('h3', { className: 'section-title', text: `Matriz real de capacidades (${capRows.length})` }),
            el(
                'div',
                { className: 'table-responsive' },
                el(
                    'table',
                    { className: 'data-table' },
                    el(
                        'thead',
                        {},
                        el(
                            'tr',
                            {},
                            el('th', { text: 'Plataforma' }),
                            el('th', { text: 'Capacidad' }),
                            el('th', { text: 'Alcance versión' }),
                            el('th', { text: 'Estado' }),
                            el('th', { text: 'Versión validada' }),
                            el('th', { text: 'Referencia oficial' })
                        )
                    ),
                    el('tbody', {}, ...capRows)
                )
            )
        );

        const helpCard = el(
            'section',
            { className: 'card section-card' },
            el('h3', { className: 'section-title', text: 'Ayuda contextual y límites operativos provisionales' }),
            el(
                'dl',
                { className: 'detail-list' },
                el('dt', { text: 'fail (Incumplimiento confirmado)' }),
                el('dd', { text: 'Existe evidencia explícita en la IR de un parámetro inseguro o incompatible con la release/hardware.' }),
                el('dt', { text: 'not-evaluable — unknown (Desconocido)' }),
                el('dd', { text: 'Falta el dato en la configuración, fue marcado como unknown o proviene de una captura partial/truncated. Nunca se convierte en pass.' }),
                el('dt', { text: 'not-evaluable — not-verifiable (Capacidad provisional)' }),
                el('dd', { text: 'La configuración parece conforme, pero la capacidad en matriz sigue en estado provisional/desconocido sin evidencia reproducible.' }),
                el('dt', { text: `Límites operativos (${PROVISIONAL_LIMITS_META.status} hasta Fase ${PROVISIONAL_LIMITS_META.requiresEmpiricalCalibrationInPhase})` }),
                el('dd', {
                    text: `CLI max ${OPERATIONAL_LIMITS.CLI_MAX_BYTES} bytes, ${OPERATIONAL_LIMITS.CLI_MAX_LINES} líneas, ${OPERATIONAL_LIMITS.CLI_MAX_LINE_LENGTH} chars/línea · JSON IR max ${OPERATIONAL_LIMITS.JSON_IR_MAX_BYTES} bytes, profundidad ${OPERATIONAL_LIMITS.JSON_MAX_DEPTH}.`
                })
            )
        );

        container.append(
            header,
            createAlertBox({
                kind: 'info',
                title: 'Alcance soportado y seguridad',
                messages: [
                    'Fabricantes objetivo actuales: Cisco IOS (15.x) y MikroTik RouterOS (7.x).',
                    'Esta aplicación no ejecuta comandos en equipos de red, no abre conexiones salientes hacia routers y redacta credenciales antes de procesar.'
                ]
            }),
            prefsCard,
            capsCard,
            helpCard
        );
    }

    draw();
}
