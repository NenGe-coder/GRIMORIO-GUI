import { loadCapabilityMatrices } from '../core/capabilities/capability-loader.js';
import { createCapabilityRegistry } from '../core/capabilities/capability-registry.js';
import { createLocalPreferencesStore } from '../infrastructure/storage/local-persistence.js';
import { revokeAllPendingExportUrls } from '../infrastructure/export/file-exporter.js';
import { createSessionStore } from './state/session-store.js';
import { initPointerSpotlight } from './effects/pointer-spotlight.js';
import { initMotionEffects } from './effects/motion-effects.js';
import { clearElement, createBadge, el } from './utils/dom-helpers.js';
import { renderDashboardView } from './views/dashboard-view.js';
import { renderBuilderView } from './views/builder-view.js';
import { renderImporterView } from './views/importer-view.js';
import { renderAuditView } from './views/audit-view.js';
import { renderComparatorView } from './views/comparator-view.js';
import { renderSettingsHelpView } from './views/settings-help-view.js';

const SVG_NS = 'http://www.w3.org/2000/svg';

function createBrandEmblem() {
    if (typeof document === 'undefined' || typeof document.createElementNS !== 'function') {
        return el('span', { className: 'brand-emblem', text: 'G' });
    }
    const svg = document.createElementNS(SVG_NS, 'svg');
    svg.setAttribute('viewBox', '0 0 32 32');
    svg.setAttribute('width', '22');
    svg.setAttribute('height', '22');
    svg.setAttribute('fill', 'none');
    svg.setAttribute('aria-hidden', 'true');

    const rect = document.createElementNS(SVG_NS, 'rect');
    rect.setAttribute('x', '4');
    rect.setAttribute('y', '5');
    rect.setAttribute('width', '24');
    rect.setAttribute('height', '22');
    rect.setAttribute('rx', '5');
    rect.setAttribute('stroke', 'currentColor');
    rect.setAttribute('stroke-width', '1.7');

    const path = document.createElementNS(SVG_NS, 'path');
    path.setAttribute('d', 'M11 11h10M11 16h10M13 21h6');
    path.setAttribute('stroke', 'currentColor');
    path.setAttribute('stroke-width', '1.7');
    path.setAttribute('stroke-linecap', 'round');

    const dot = document.createElementNS(SVG_NS, 'circle');
    dot.setAttribute('cx', '24');
    dot.setAttribute('cy', '8');
    dot.setAttribute('r', '2.3');
    dot.setAttribute('fill', '#38bdf8');

    svg.append(rect, path, dot);
    return el('span', { className: 'brand-emblem', attrs: { 'aria-hidden': 'true' } }, svg);
}

const NAV_ITEMS = Object.freeze([
    { id: 'dashboard', label: 'Dashboard' },
    { id: 'builder', label: 'Constructor IR' },
    { id: 'importer', label: 'Importador' },
    { id: 'audit', label: 'Auditoría' },
    { id: 'comparator', label: 'Comparador' },
    { id: 'settings', label: 'Configuración y Ayuda' }
]);

/**
 * Monta la aplicación web cliente GRIMORIO GUI (NENGEBIT:TELECOM) sobre un contenedor raíz.
 * Encapsula estado de sesión, navegación accesible, tema claro/oscuro y carga real de capacidades.
 * @param {HTMLElement} rootElement
 * @param {object} [options]
 */
export async function mountNetconfigApp(
    rootElement,
    {
        capabilityUrls = [
            './data/capabilities/cisco-ios-15.json',
            './data/capabilities/mikrotik-ros-7.json'
        ],
        storage = null,
        skipInitialLoad = false
    } = {}
) {
    if (!rootElement) {
        throw new Error('Se requiere un elemento raíz válido para montar GRIMORIO GUI.');
    }

    const prefsStore = createLocalPreferencesStore(storage);
    const store = createSessionStore();
    const spotlightHandle = initPointerSpotlight();
    const motionHandle = initMotionEffects(rootElement);
    let mobileMenuOpen = false;

    function applyTheme(theme) {
        prefsStore.setTheme(theme);
        if (typeof document !== 'undefined' && document.documentElement) {
            document.documentElement.setAttribute('data-theme', theme);
        }
        rootElement.setAttribute('data-theme', theme);
    }

    applyTheme(prefsStore.getState().theme);

    const handleKeydown = (ev) => {
        if (ev.key === 'Escape' && mobileMenuOpen) {
            mobileMenuOpen = false;
            renderShell();
        }
    };
    rootElement.addEventListener('keydown', handleKeydown);

    const navigate = (viewId) => {
        mobileMenuOpen = false;
        store.setActiveView(viewId);
    };

    const toggleTheme = (explicitTheme = null) => {
        const current = prefsStore.getState().theme;
        const next = explicitTheme || (current === 'dark' ? 'light' : 'dark');
        applyTheme(next);
        renderShell();
    };

    const shellContainer = el('div', { className: 'app-shell' });
    clearElement(rootElement);
    rootElement.appendChild(shellContainer);

    function renderActiveView(mainBody) {
        const activeId = store.getState().activeView;
        switch (activeId) {
            case 'builder':
                renderBuilderView(mainBody, { store, onNavigate: navigate });
                break;
            case 'importer':
                renderImporterView(mainBody, { store, onNavigate: navigate });
                break;
            case 'audit':
                renderAuditView(mainBody, { store });
                break;
            case 'comparator':
                renderComparatorView(mainBody, { store });
                break;
            case 'settings':
                renderSettingsHelpView(mainBody, { store, prefsStore, onThemeChange: toggleTheme });
                break;
            case 'dashboard':
            default:
                renderDashboardView(mainBody, { store, onNavigate: navigate });
                break;
        }
    }

    function renderShell() {
        clearElement(shellContainer);
        const st = store.getState();
        const theme = prefsStore.getState().theme;
        const verifiedCount = st.vendorProfiles.reduce((acc, p) => acc + p.stats.verifiedCount, 0);

        const navButtons = NAV_ITEMS.map((item) => {
            const isActive = st.activeView === item.id;
            const attrs = {
                'data-view': item.id
            };
            if (isActive) {
                attrs['aria-current'] = 'page';
            }
            return el('button', {
                type: 'button',
                className: `nav-link${isActive ? ' is-active' : ''}`,
                text: item.label,
                attrs,
                onClick: () => navigate(item.id)
            });
        });

        const sidebar = el(
            'aside',
            {
                id: 'app-sidebar',
                className: `app-sidebar${mobileMenuOpen ? ' is-open' : ''}`,
                attrs: { 'aria-label': 'Navegación principal' }
            },
            el(
                'div',
                { className: 'brand-block' },
                el(
                    'div',
                    { className: 'brand-header-row' },
                    createBrandEmblem(),
                    el(
                        'div',
                        { className: 'brand-text-group' },
                        el('span', { className: 'brand-kicker', text: 'NENGEBIT:TELECOM · CLIENT-ONLY' }),
                        el('h1', { className: 'brand-title', text: 'GRIMORIO GUI' })
                    )
                ),
                el('span', { className: 'brand-version', text: 'Cisco IOS 15.x · RouterOS 7.x' })
            ),
            el('nav', { className: 'sidebar-nav' }, ...navButtons),
            el(
                'div',
                { className: 'sidebar-footer' },
                createBadge(
                    st.matricesLoaded
                        ? `${verifiedCount} cap. verificadas`
                        : (st.matricesError ? 'Error de matriz' : 'Cargando matrices...'),
                    verifiedCount === 0 ? 'warning' : 'pass'
                ),
                el('button', {
                    id: 'theme-toggle-btn',
                    type: 'button',
                    className: 'btn btn--ghost btn--block',
                    text: theme === 'dark' ? 'Cambiar a tema claro' : 'Cambiar a tema oscuro',
                    attrs: { 'aria-pressed': String(theme === 'light') },
                    onClick: () => toggleTheme()
                })
            )
        );

        const topbar = el(
            'header',
            { className: 'app-topbar' },
            el('button', {
                id: 'mobile-menu-toggle',
                type: 'button',
                className: 'btn btn--ghost mobile-only-btn',
                text: mobileMenuOpen ? 'Cerrar menú' : 'Menú',
                attrs: {
                    'aria-expanded': String(mobileMenuOpen),
                    'aria-controls': 'app-sidebar'
                },
                onClick: () => {
                    mobileMenuOpen = !mobileMenuOpen;
                    renderShell();
                }
            }),
            el(
                'div',
                { className: 'topbar-meta' },
                el('span', { className: 'topbar-pill', text: 'GRIMORIO GUI · Local' }),
                el('span', { className: 'topbar-pill', text: `Sesión local: ${st.documents.length} IR` })
            ),
            createBadge('Generación real bloqueada (sin ev. verificada)', verifiedCount === 0 ? 'provisional' : 'pass')
        );

        const mainBody = el('main', {
            id: 'app-main',
            className: 'app-main view-stage',
            attrs: { tabindex: '-1' }
        });
        renderActiveView(mainBody);

        const appFooter = el(
            'footer',
            { className: 'app-footer' },
            el('span', {}, el('strong', { text: 'GRIMORIO GUI' }), ' · Diseñado y desarrollado por ', el('strong', { text: 'NENGEBIT:TELECOM' })),
            el('span', { text: 'Ejecución determinista local · Sin backend ni ejecución remota · Cisco IOS 15.x y RouterOS 7.x' })
        );

        const contentColumn = el('div', { className: 'app-content-col' }, topbar, mainBody, appFooter);
        shellContainer.append(sidebar, contentColumn);
    }

    const unsubscribe = store.subscribe(() => {
        renderShell();
    });

    renderShell();

    if (!skipInitialLoad) {
        const res = await loadCapabilityMatrices({ urls: capabilityUrls });
        if (!res.ok) {
            store.setCapabilityData({
                registry: null,
                vendorProfiles: [],
                capabilitiesCatalog: [],
                error: res.errors.map((e) => `[${e.code}] ${e.message}`).join(' ')
            });
        } else {
            const registry = createCapabilityRegistry();
            const catalog = [];
            for (const matrix of res.value) {
                registry.registerMatrix(matrix);
                for (const cap of matrix.capabilities) {
                    catalog.push({
                        ...cap,
                        vendor: matrix.vendor,
                        osFamily: matrix.osFamily
                    });
                }
            }
            store.setCapabilityData({
                registry,
                vendorProfiles: registry.listVendorProfiles(),
                capabilitiesCatalog: catalog,
                error: null
            });
        }
    }

    return Object.freeze({
        store,
        prefsStore,
        navigate,
        toggleTheme,
        destroy() {
            unsubscribe();
            spotlightHandle.destroy();
            motionHandle.destroy();
            rootElement.removeEventListener('keydown', handleKeydown);
            revokeAllPendingExportUrls();
            clearElement(rootElement);
        }
    });
}
