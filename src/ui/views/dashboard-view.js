import { clearElement, createAlertBox, createBadge, el } from '../utils/dom-helpers.js';

/**
 * Renderiza el Dashboard general con estado real de capacidades,
 * accesos rápidos y actividad de sesión sin exponer secretos.
 */
export function renderDashboardView(container, { store, onNavigate }) {
    clearElement(container);
    const state = store.getState();

    const totalCaps = state.capabilitiesCatalog.length;
    const verifiedCaps = state.vendorProfiles.reduce((acc, p) => acc + p.stats.verifiedCount, 0);
    const provisionalCaps = state.vendorProfiles.reduce((acc, p) => acc + p.stats.provisionalCount, 0);
    const unknownCaps = state.vendorProfiles.reduce((acc, p) => acc + p.stats.unknownCount, 0);

    const header = el(
        'div',
        { className: 'view-header' },
        el('span', { className: 'view-kicker', text: 'GRIMORIO GUI · NENGEBIT:TELECOM' }),
        el('h2', { className: 'view-title', text: 'Panel General — GRIMORIO GUI' }),
        el('p', {
            className: 'view-subtitle',
            text: 'Entorno cliente determinista para construir, importar, comparar y auditar configuraciones Cisco IOS 15.x y MikroTik RouterOS 7.x sin ejecución remota.'
        })
    );

    const kpiGrid = el(
        'div',
        { className: 'kpi-grid' },
        el(
            'div',
            { className: 'card kpi-card' },
            el('span', { className: 'kpi-label', text: 'Capacidades documentadas' }),
            el('strong', { className: 'kpi-value', text: String(totalCaps) }),
            el('span', { className: 'kpi-meta', text: `${provisionalCaps} provisionales · ${unknownCaps} desconocidas` })
        ),
        el(
            'div',
            { className: 'card kpi-card' },
            el('span', { className: 'kpi-label', text: 'Capacidades verificadas' }),
            el('strong', { className: 'kpi-value', text: String(verifiedCaps) }),
            createBadge(verifiedCaps === 0 ? 'Generación bloqueada' : 'Habilitada parcial', verifiedCaps === 0 ? 'warning' : 'pass')
        ),
        el(
            'div',
            { className: 'card kpi-card' },
            el('span', { className: 'kpi-label', text: 'IR en sesión' }),
            el('strong', { className: 'kpi-value', text: String(state.documents.length) }),
            el('span', { className: 'kpi-meta', text: 'Almacenadas solo en memoria local' })
        ),
        el(
            'div',
            { className: 'card kpi-card' },
            el('span', { className: 'kpi-label', text: 'Auditorías / Comparaciones' }),
            el('strong', { className: 'kpi-value', text: `${state.auditCount} / ${state.comparisonCount}` }),
            el('span', { className: 'kpi-meta', text: 'Ejecución determinista local' })
        )
    );

    const statusBanner = state.matricesError
        ? createAlertBox({
            kind: 'error',
            title: 'Error cargando matrices de capacidades',
            messages: [state.matricesError]
        })
        : createAlertBox({
            kind: verifiedCaps === 0 ? 'warning' : 'info',
            title: 'Transparencia sobre capacidades y limitaciones',
            messages: [
                `Matrices cargadas: ${state.vendorProfiles.map((p) => `${p.vendor.toUpperCase()} ${p.osFamily.toUpperCase()} (${p.targetVersionScope})`).join(' · ') || 'Ninguna'}.`,
                `Estado actual: ${verifiedCaps} capacidades verificadas. GenerationGate mantiene bloqueada la generación automática CLI hasta contar con evidencia reproducible en laboratorio.`,
                'La auditoría estática y comparación IR evalúan configuraciones de forma determinista diferenciando fallo confirmado, estado desconocido y no verificable.'
            ]
        });

    const quickActions = el(
        'section',
        { className: 'card section-card' },
        el('h3', { className: 'section-title', text: 'Accesos rápidos' }),
        el(
            'div',
            { className: 'quick-actions' },
            el('button', {
                type: 'button',
                className: 'btn btn--primary',
                text: 'Constructor guiado IR',
                onClick: () => onNavigate('builder')
            }),
            el('button', {
                type: 'button',
                className: 'btn btn--primary',
                text: 'Importar configuración CLI / JSON',
                onClick: () => onNavigate('importer')
            }),
            el('button', {
                type: 'button',
                className: 'btn btn--secondary',
                text: 'Ejecutar Auditoría',
                onClick: () => onNavigate('audit')
            }),
            el('button', {
                type: 'button',
                className: 'btn btn--secondary',
                text: 'Comparar IR',
                onClick: () => onNavigate('comparator')
            }),
            el('button', {
                type: 'button',
                className: 'btn btn--ghost',
                text: 'Capacidades y Ayuda',
                onClick: () => onNavigate('settings')
            })
        )
    );

    const activityItems = state.activityLog.length > 0
        ? el(
            'ul',
            { className: 'activity-list' },
            ...state.activityLog.map((item) =>
                el(
                    'li',
                    { className: 'activity-item' },
                    createBadge(item.kind, 'neutral'),
                    el('span', { className: 'activity-text', text: item.summary }),
                    el('span', { className: 'activity-time', text: item.timestamp.slice(11, 19) })
                )
            )
        )
        : el('p', {
            className: 'empty-state',
            text: 'Aún no hay actividad registrada. Importa una configuración o construye una IR guiada para comenzar.'
        });

    const activityCard = el(
        'section',
        { className: 'card section-card' },
        el('h3', { className: 'section-title', text: 'Actividad reciente de la sesión' }),
        activityItems
    );

    container.append(header, kpiGrid, statusBanner, quickActions, activityCard);
}
