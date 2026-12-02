import { compareIrDocumentsWithAudit } from '../../core/comparator/ir-comparator.js';
import {
    buildExportFilename,
    exportContentControlled,
    formatComparisonReportAsText,
    prepareComparisonJsonExport
} from '../../infrastructure/export/file-exporter.js';
import { clearElement, createAlertBox, createBadge, el } from '../utils/dom-helpers.js';

function impactVariant(impact) {
    if (impact === 'critical' || impact === 'high' || impact === 'medium') {
        return impact;
    }
    return 'neutral';
}

function changeTypeVariant(ct) {
    if (ct === 'modified') return 'high';
    if (ct === 'added') return 'pass';
    if (ct === 'removed') return 'critical';
    if (ct === 'not-comparable') return 'unknown';
    return 'neutral';
}

/**
 * Vista interactiva de Comparador Determinista IR.
 */
export function renderComparatorView(container, { store }) {
    const docs = store.getState().documents;
    const viewState = {
        baseId: store.getState().selectedCompareBaseId || (docs[0] ? docs[0].id : ''),
        targetId: store.getState().selectedCompareTargetId || (docs[1] ? docs[1].id : (docs[0] ? docs[0].id : '')),
        changeFilter: 'all',
        securityOnly: false,
        errors: [],
        exportNote: null
    };

    function runComparison() {
        viewState.errors = [];
        viewState.exportNote = null;
        const st = store.getState();
        const baseDoc = st.documents.find((d) => d.id === viewState.baseId);
        const targetDoc = st.documents.find((d) => d.id === viewState.targetId);

        if (!baseDoc || !targetDoc) {
            viewState.errors = ['Selecciona una configuración Base (A) y una Destino (B) válidas.'];
            draw();
            return;
        }
        if (!st.capabilityRegistry) {
            viewState.errors = ['CapabilityRegistry no inicializado.'];
            draw();
            return;
        }

        const res = compareIrDocumentsWithAudit(baseDoc.document, targetDoc.document, {
            capabilityRegistry: st.capabilityRegistry,
            strictCapabilityVerification: true
        });
        if (!res.ok) {
            viewState.errors = res.errors.map((e) => `[${e.code}] ${e.message}${e.path ? ` (${e.path})` : ''}`);
            draw();
            return;
        }

        store.setComparisonSelectionAndResult(baseDoc.id, targetDoc.id, res.value);
        draw();
    }

    function draw() {
        clearElement(container);
        const st = store.getState();
        const currentDocs = st.documents;
        const resultBundle = st.lastComparisonResult;
        const rep = resultBundle ? (resultBundle.comparisonReport || resultBundle) : null;

        const header = el(
            'div',
            { className: 'view-header' },
            el('h2', { className: 'view-title', text: 'Comparador Determinista de Configuraciones (IR)' }),
            el('p', {
                className: 'view-subtitle',
                text: 'Compara dos IR de la misma plataforma sin exponer secretos en texto claro, clasificando certeza e impacto de seguridad.'
            })
        );

        const optFor = (selectedId) => currentDocs.length > 0
            ? currentDocs.map((d) => {
                const o = el('option', { value: d.id, text: `${d.label} (${d.vendor}/${d.osFamily} ${d.osVersion} · ${d.completeness})` });
                if (d.id === selectedId) o.selected = true;
                return o;
            })
            : [el('option', { value: '', text: 'Sin IR disponibles en sesión' })];

        const baseSelect = el('select', { id: 'cmp-base-select', className: 'form-control' }, ...optFor(viewState.baseId));
        baseSelect.addEventListener('change', () => { viewState.baseId = baseSelect.value; });

        const targetSelect = el('select', { id: 'cmp-target-select', className: 'form-control' }, ...optFor(viewState.targetId));
        targetSelect.addEventListener('change', () => { viewState.targetId = targetSelect.value; });

        const controls = el(
            'section',
            { className: 'card section-card' },
            el(
                'div',
                { className: 'form-grid' },
                el('div', { className: 'form-field' }, el('label', { forId: 'cmp-base-select', className: 'form-label', text: 'Configuración Base (A)' }), baseSelect),
                el('div', { className: 'form-field' }, el('label', { forId: 'cmp-target-select', className: 'form-label', text: 'Configuración Nueva / Destino (B)' }), targetSelect)
            ),
            el(
                'div',
                { className: 'action-row' },
                el('button', {
                    id: 'cmp-run-btn',
                    type: 'button',
                    className: 'btn btn--primary',
                    disabled: currentDocs.length === 0,
                    text: 'Ejecutar Comparación IR',
                    onClick: runComparison
                })
            )
        );

        container.append(header, controls);

        if (viewState.errors.length > 0) {
            container.appendChild(createAlertBox({
                kind: 'error',
                title: 'Comparación rechazada',
                messages: viewState.errors
            }));
        }

        if (!rep) {
            container.appendChild(
                el('p', {
                    className: 'empty-state',
                    text: currentDocs.length < 2
                        ? 'Importa o construye al menos dos configuraciones IR para comparar cambios entre ellas.'
                        : 'Selecciona Base (A) y Destino (B) y pulsa "Ejecutar Comparación IR".'
                })
            );
            return;
        }

        const kpiGrid = el(
            'div',
            { className: 'kpi-grid' },
            el('div', { className: 'card kpi-card' }, el('span', { className: 'kpi-label', text: 'Modificados' }), el('strong', { className: 'kpi-value', text: String(rep.summary.byChangeType.modified) })),
            el('div', { className: 'card kpi-card' }, el('span', { className: 'kpi-label', text: 'Añadidos / Eliminados' }), el('strong', { className: 'kpi-value', text: `${rep.summary.byChangeType.added} / ${rep.summary.byChangeType.removed}` })),
            el('div', { className: 'card kpi-card' }, el('span', { className: 'kpi-label', text: 'No comparables / Sin cambios' }), el('strong', { className: 'kpi-value', text: `${rep.summary.byChangeType['not-comparable']} / ${rep.summary.byChangeType.unchanged}` })),
            el('div', { className: 'card kpi-card' }, el('span', { className: 'kpi-label', text: 'Relevantes seg. / Delta fail' }), el('strong', { className: 'kpi-value', text: `${rep.summary.securityRelevantChangesCount} / ${rep.auditComparison ? rep.auditComparison.failDelta : 'n/a'}` }))
        );
        container.appendChild(kpiGrid);

        if (rep.integrityWarnings && rep.integrityWarnings.length > 0) {
            container.appendChild(createAlertBox({
                kind: 'warning',
                title: 'Advertencias de comparación e incertidumbre',
                messages: rep.integrityWarnings
            }));
        }

        const typeSelect = el(
            'select',
            { id: 'cmp-filter-type', className: 'form-control' },
            ...[
                { value: 'all', label: 'Tipo: Todos' },
                { value: 'modified', label: 'Modificados' },
                { value: 'added', label: 'Añadidos' },
                { value: 'removed', label: 'Eliminados' },
                { value: 'not-comparable', label: 'No comparables (unknown/null/redactado)' },
                { value: 'unchanged', label: 'Sin cambios confirmados' }
            ].map((o) => {
                const opt = el('option', { value: o.value, text: o.label });
                if (o.value === viewState.changeFilter) opt.selected = true;
                return opt;
            })
        );
        typeSelect.addEventListener('change', () => { viewState.changeFilter = typeSelect.value; draw(); });

        const secCheck = el('input', {
            id: 'cmp-filter-security',
            type: 'checkbox'
        });
        secCheck.checked = viewState.securityOnly;
        secCheck.addEventListener('change', () => { viewState.securityOnly = secCheck.checked; draw(); });

        const filteredDiffs = rep.differences.filter((d) => {
            if (viewState.changeFilter !== 'all' && d.changeType !== viewState.changeFilter) return false;
            if (viewState.securityOnly && !d.isSecurityRelevant) return false;
            return true;
        });

        const diffRows = filteredDiffs.map((d) =>
            el(
                'tr',
                { className: `diff-row diff-row--${d.changeType}` },
                el('td', { className: 'mono-cell', text: d.canonicalPath }),
                el('td', {}, createBadge(d.changeType, changeTypeVariant(d.changeType))),
                el('td', {}, createBadge(d.certainty, d.certainty === 'confirmed' ? 'pass' : 'warning')),
                el('td', {}, createBadge(`${d.securityImpact} · ${d.securityDirection}`, impactVariant(d.securityImpact))),
                el('td', { className: 'mono-cell', text: typeof d.baseline.valueSummary === 'object' && d.baseline.valueSummary !== null ? JSON.stringify(d.baseline.valueSummary) : String(d.baseline.valueSummary) }),
                el('td', { className: 'mono-cell', text: typeof d.target.valueSummary === 'object' && d.target.valueSummary !== null ? JSON.stringify(d.target.valueSummary) : String(d.target.valueSummary) }),
                el('td', { text: d.explanation })
            )
        );

        const tableSection = el(
            'section',
            { className: 'card section-card' },
            el(
                'div',
                { className: 'card-head-row' },
                el('h3', { className: 'section-title', text: `Diferencias (${filteredDiffs.length}/${rep.differences.length})` }),
                el(
                    'div',
                    { className: 'action-row' },
                    el('button', {
                        id: 'cmp-export-json',
                        type: 'button',
                        className: 'btn btn--ghost',
                        text: 'Exportar JSON',
                        onClick: () => {
                            const ex = exportContentControlled({
                                content: prepareComparisonJsonExport(rep),
                                mimeType: 'application/json;charset=utf-8',
                                filename: buildExportFilename('compare', {
                                    vendor: rep.platform.vendor,
                                    irId: rep.baselineMeta.irId,
                                    targetId: rep.targetMeta.irId,
                                    ext: 'json'
                                })
                            });
                            viewState.exportNote = ex.ok ? `Exportado ${ex.value.filename} (${ex.value.byteSize} bytes).` : null;
                            viewState.errors = ex.ok ? [] : ex.errors.map((e) => `[${e.code}] ${e.message}`);
                            draw();
                        }
                    }),
                    el('button', {
                        id: 'cmp-export-txt',
                        type: 'button',
                        className: 'btn btn--ghost',
                        text: 'Exportar TXT',
                        onClick: () => {
                            const ex = exportContentControlled({
                                content: formatComparisonReportAsText(rep),
                                mimeType: 'text/plain;charset=utf-8',
                                filename: buildExportFilename('compare', {
                                    vendor: rep.platform.vendor,
                                    irId: rep.baselineMeta.irId,
                                    targetId: rep.targetMeta.irId,
                                    ext: 'txt'
                                })
                            });
                            viewState.exportNote = ex.ok ? `Exportado ${ex.value.filename} (${ex.value.byteSize} bytes).` : null;
                            viewState.errors = ex.ok ? [] : ex.errors.map((e) => `[${e.code}] ${e.message}`);
                            draw();
                        }
                    })
                )
            ),
            el(
                'div',
                { className: 'filter-bar' },
                el('div', { className: 'form-field' }, el('label', { forId: 'cmp-filter-type', className: 'form-label', text: 'Tipo de cambio' }), typeSelect),
                el('div', { className: 'form-field form-field--checkbox' }, el('label', { forId: 'cmp-filter-security', className: 'checkbox-label' }, secCheck, el('span', { text: 'Solo cambios relevantes para seguridad' })))
            ),
            filteredDiffs.length > 0
                ? el(
                    'div',
                    { className: 'table-responsive' },
                    el(
                        'table',
                        { className: 'data-table', attrs: { id: 'cmp-diff-table' } },
                        el(
                            'thead',
                            {},
                            el(
                                'tr',
                                {},
                                el('th', { text: 'Ruta IR' }),
                                el('th', { text: 'Cambio' }),
                                el('th', { text: 'Certeza' }),
                                el('th', { text: 'Seguridad' }),
                                el('th', { text: 'Valor Base (A)' }),
                                el('th', { text: 'Valor Destino (B)' }),
                                el('th', { text: 'Explicación' })
                            )
                        ),
                        el('tbody', {}, ...diffRows)
                    )
                )
                : el('p', { className: 'empty-state', text: 'No hay diferencias para mostrar con el filtro actual.' })
        );

        container.appendChild(tableSection);

        if (viewState.exportNote) {
            container.appendChild(createAlertBox({ kind: 'info', title: 'Exportación completada', messages: [viewState.exportNote] }));
        }
    }

    draw();
}
