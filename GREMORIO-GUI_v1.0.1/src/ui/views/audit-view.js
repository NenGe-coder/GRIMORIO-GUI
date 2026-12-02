import { auditConfigurationIr } from '../../core/audit/audit-engine.js';
import {
    buildExportFilename,
    exportContentControlled,
    formatAuditReportAsText,
    prepareAuditJsonExport
} from '../../infrastructure/export/file-exporter.js';
import { clearElement, createAlertBox, createBadge, el } from '../utils/dom-helpers.js';

function statusBadgeVariant(finding) {
    if (finding.status === 'fail') {
        return finding.severity === 'critical' || finding.severity === 'high' ? 'critical' : 'high';
    }
    if (finding.status === 'pass') {
        return 'pass';
    }
    if (finding.status === 'not-applicable') {
        return 'neutral';
    }
    if (finding.observedState === 'unknown') {
        return 'unknown';
    }
    return 'provisional';
}

function observedLabel(finding) {
    if (finding.status === 'fail') return 'Incumplimiento';
    if (finding.status === 'pass') return 'Cumplimiento verificado';
    if (finding.status === 'not-applicable') return 'No aplicable';
    if (finding.observedState === 'unknown') return 'Desconocido (unknown)';
    return 'No verificable (provisional)';
}

/**
 * Renderiza la vista de Auditoría Estática con filtros, evidencia/procedencia y panel de detalle.
 */
export function renderAuditView(container, { store }) {
    const viewState = {
        selectedDocId: store.getState().selectedAuditIrId || (store.getState().documents[0] ? store.getState().documents[0].id : ''),
        severityFilter: 'all',
        statusFilter: 'all',
        vendorFilter: 'all',
        searchQuery: '',
        selectedRuleId: null,
        errors: [],
        exportNote: null
    };

    function runAudit() {
        viewState.errors = [];
        viewState.exportNote = null;
        const st = store.getState();
        const docRecord = st.documents.find((d) => d.id === viewState.selectedDocId);
        if (!docRecord) {
            viewState.errors = ['Selecciona una configuración IR válida para ejecutar la auditoría.'];
            draw();
            return;
        }
        if (!st.capabilityRegistry) {
            viewState.errors = ['CapabilityRegistry no inicializado; no es posible auditar.'];
            draw();
            return;
        }

        const res = auditConfigurationIr(docRecord.document, {
            capabilityRegistry: st.capabilityRegistry,
            strictCapabilityVerification: true
        });
        if (!res.ok) {
            viewState.errors = res.errors.map((e) => `[${e.code}] ${e.message}`);
            draw();
            return;
        }

        viewState.selectedRuleId = res.value.findings[0] ? res.value.findings[0].ruleId : null;
        store.setAuditSelectionAndResult(docRecord.id, res.value);
        draw();
    }

    function draw() {
        clearElement(container);
        const st = store.getState();
        const docs = st.documents;
        const report = st.lastAuditReport;

        const header = el(
            'div',
            { className: 'view-header' },
            el('h2', { className: 'view-title', text: 'Auditoría Estática Determinista' }),
            el('p', {
                className: 'view-subtitle',
                text: 'Evalúa configuraciones IR diferenciando incumplimientos confirmados, datos desconocidos y capacidades no verificables.'
            })
        );

        const docSelect = el(
            'select',
            { id: 'audit-ir-select', className: 'form-control' },
            ...(docs.length > 0
                ? docs.map((d) => {
                    const opt = el('option', { value: d.id, text: `${d.label} (${d.vendor}/${d.osFamily} ${d.osVersion} · ${d.completeness})` });
                    if (d.id === viewState.selectedDocId) opt.selected = true;
                    return opt;
                })
                : [el('option', { value: '', text: 'Sin configuraciones IR en sesión (usa Importador o Constructor)' })])
        );
        docSelect.addEventListener('change', () => {
            viewState.selectedDocId = docSelect.value;
        });

        const controlsCard = el(
            'section',
            { className: 'card section-card' },
            el(
                'div',
                { className: 'form-grid' },
                el('div', { className: 'form-field' }, el('label', { forId: 'audit-ir-select', className: 'form-label', text: 'Configuración IR objetivo' }), docSelect)
            ),
            el(
                'div',
                { className: 'action-row' },
                el('button', {
                    id: 'audit-run-btn',
                    type: 'button',
                    className: 'btn btn--primary',
                    disabled: docs.length === 0,
                    text: 'Ejecutar Auditoría Estática',
                    onClick: runAudit
                })
            )
        );

        container.append(header, controlsCard);

        if (viewState.errors.length > 0) {
            container.appendChild(createAlertBox({
                kind: 'error',
                title: 'No se pudo completar la auditoría',
                messages: viewState.errors
            }));
        }

        if (!report) {
            container.appendChild(
                el('p', {
                    className: 'empty-state',
                    text: docs.length === 0
                        ? 'Importa una configuración o construye una en el Constructor para habilitar la auditoría.'
                        : 'Selecciona la IR arriba y pulsa "Ejecutar Auditoría Estática" para inspeccionar hallazgos.'
                })
            );
            return;
        }

        const kpiStrip = el(
            'div',
            { className: 'kpi-grid' },
            el('div', { className: 'card kpi-card' }, el('span', { className: 'kpi-label', text: 'Total reglas' }), el('strong', { className: 'kpi-value', text: String(report.summary.totalFindings) })),
            el('div', { className: 'card kpi-card' }, el('span', { className: 'kpi-label', text: 'Incumplimientos (fail)' }), el('strong', { className: 'kpi-value kpi-value--danger', text: String(report.summary.byStatus.fail) })),
            el('div', { className: 'card kpi-card' }, el('span', { className: 'kpi-label', text: 'Desconocido / No verificable' }), el('strong', { className: 'kpi-value kpi-value--warn', text: String(report.summary.byStatus['not-evaluable']) })),
            el('div', { className: 'card kpi-card' }, el('span', { className: 'kpi-label', text: 'Verificados / No aplicable' }), el('strong', { className: 'kpi-value', text: `${report.summary.byStatus.pass} / ${report.summary.byStatus['not-applicable']}` }))
        );
        container.appendChild(kpiStrip);

        if (report.integrityWarnings && report.integrityWarnings.length > 0) {
            container.appendChild(createAlertBox({
                kind: 'warning',
                title: 'Advertencias de integridad y verificación de capacidades',
                messages: report.integrityWarnings
            }));
        }

        const sevFilter = el(
            'select',
            { id: 'audit-filter-severity', className: 'form-control' },
            ...[
                { value: 'all', label: 'Severidad: Todas' },
                { value: 'critical', label: 'Critical' },
                { value: 'high', label: 'High' },
                { value: 'medium', label: 'Medium' },
                { value: 'low', label: 'Low' },
                { value: 'informational', label: 'Informational' }
            ].map((o) => {
                const opt = el('option', { value: o.value, text: o.label });
                if (o.value === viewState.severityFilter) opt.selected = true;
                return opt;
            })
        );
        sevFilter.addEventListener('change', () => { viewState.severityFilter = sevFilter.value; draw(); });

        const statusFilter = el(
            'select',
            { id: 'audit-filter-status', className: 'form-control' },
            ...[
                { value: 'all', label: 'Estado: Todos' },
                { value: 'fail', label: 'Incumplimiento (fail)' },
                { value: 'not-evaluable', label: 'Desconocido / No verificable (not-evaluable)' },
                { value: 'not-applicable', label: 'No aplicable (not-applicable)' },
                { value: 'pass', label: 'Cumplimiento verificado (pass)' }
            ].map((o) => {
                const opt = el('option', { value: o.value, text: o.label });
                if (o.value === viewState.statusFilter) opt.selected = true;
                return opt;
            })
        );
        statusFilter.addEventListener('change', () => { viewState.statusFilter = statusFilter.value; draw(); });

        const vendorFilter = el(
            'select',
            { id: 'audit-filter-vendor', className: 'form-control' },
            ...[
                { value: 'all', label: 'Fabricante: Todos' },
                { value: 'cisco', label: 'Cisco IOS' },
                { value: 'mikrotik', label: 'MikroTik RouterOS' }
            ].map((o) => {
                const opt = el('option', { value: o.value, text: o.label });
                if (o.value === viewState.vendorFilter) opt.selected = true;
                return opt;
            })
        );
        vendorFilter.addEventListener('change', () => { viewState.vendorFilter = vendorFilter.value; draw(); });

        const searchInput = el('input', {
            id: 'audit-filter-search',
            type: 'search',
            className: 'form-control',
            value: viewState.searchQuery,
            placeholder: 'Buscar regla, campo o título...'
        });
        searchInput.addEventListener('input', () => { viewState.searchQuery = searchInput.value; draw(); });

        const filteredFindings = report.findings.filter((f) => {
            if (viewState.severityFilter !== 'all' && f.severity !== viewState.severityFilter) return false;
            if (viewState.statusFilter !== 'all' && f.status !== viewState.statusFilter) return false;
            if (viewState.vendorFilter !== 'all' && f.vendor !== viewState.vendorFilter) return false;
            if (viewState.searchQuery.trim().length > 0) {
                const q = viewState.searchQuery.trim().toLowerCase();
                const hit =
                    f.ruleId.toLowerCase().includes(q) ||
                    f.title.toLowerCase().includes(q) ||
                    f.affectedField.toLowerCase().includes(q);
                if (!hit) return false;
            }
            return true;
        });

        const selectedFinding =
            filteredFindings.find((f) => f.ruleId === viewState.selectedRuleId) ||
            filteredFindings[0] ||
            null;

        const filterBar = el(
            'div',
            { className: 'filter-bar' },
            el('div', { className: 'form-field' }, el('label', { forId: 'audit-filter-severity', className: 'form-label', text: 'Severidad' }), sevFilter),
            el('div', { className: 'form-field' }, el('label', { forId: 'audit-filter-status', className: 'form-label', text: 'Estado' }), statusFilter),
            el('div', { className: 'form-field' }, el('label', { forId: 'audit-filter-vendor', className: 'form-label', text: 'Fabricante' }), vendorFilter),
            el('div', { className: 'form-field' }, el('label', { forId: 'audit-filter-search', className: 'form-label', text: 'Filtro de texto' }), searchInput)
        );

        const rows = filteredFindings.map((f) => {
            const isSelected = selectedFinding && selectedFinding.ruleId === f.ruleId;
            const row = el(
                'tr',
                {
                    className: `finding-row finding-row--${statusBadgeVariant(f)}${isSelected ? ' is-selected' : ''}`,
                    attrs: { tabindex: '0', role: 'button', 'aria-selected': String(Boolean(isSelected)) },
                    onClick: () => {
                        viewState.selectedRuleId = f.ruleId;
                        draw();
                    }
                },
                el('td', { className: 'mono-cell', text: f.ruleId }),
                el('td', {}, createBadge(f.severity, f.severity)),
                el('td', {}, createBadge(observedLabel(f), statusBadgeVariant(f))),
                el('td', { text: `${f.vendor}/${f.osFamily}` }),
                el('td', { className: 'mono-cell', text: f.affectedField }),
                el('td', { text: f.title })
            );
            row.addEventListener('keydown', (ev) => {
                if (ev.key === 'Enter' || ev.key === ' ') {
                    ev.preventDefault();
                    viewState.selectedRuleId = f.ruleId;
                    draw();
                }
            });
            return row;
        });

        const tableWrap = filteredFindings.length > 0
            ? el(
                'div',
                { className: 'table-responsive' },
                el(
                    'table',
                    { className: 'data-table', attrs: { id: 'audit-findings-table' } },
                    el(
                        'thead',
                        {},
                        el(
                            'tr',
                            {},
                            el('th', { text: 'Regla' }),
                            el('th', { text: 'Severidad' }),
                            el('th', { text: 'Diagnóstico observado' }),
                            el('th', { text: 'Plataforma' }),
                            el('th', { text: 'Campo IR' }),
                            el('th', { text: 'Descripción' })
                        )
                    ),
                    el('tbody', {}, ...rows)
                )
            )
            : el('p', { className: 'empty-state', text: 'Ningún hallazgo coincide con los filtros actuales.' });

        const exportBar = el(
            'div',
            { className: 'card-head-row' },
            el('h3', { className: 'section-title', text: `Hallazgos (${filteredFindings.length}/${report.findings.length})` }),
            el(
                'div',
                { className: 'action-row' },
                el('button', {
                    id: 'audit-export-json',
                    type: 'button',
                    className: 'btn btn--ghost',
                    text: 'Exportar JSON',
                    onClick: () => {
                        const ex = exportContentControlled({
                            content: prepareAuditJsonExport(report),
                            mimeType: 'application/json;charset=utf-8',
                            filename: buildExportFilename('audit', {
                                vendor: report.targetProfile.vendor,
                                irId: report.irId,
                                ext: 'json'
                            })
                        });
                        viewState.exportNote = ex.ok ? `Exportado ${ex.value.filename} (${ex.value.byteSize} bytes).` : null;
                        viewState.errors = ex.ok ? [] : ex.errors.map((e) => `[${e.code}] ${e.message}`);
                        draw();
                    }
                }),
                el('button', {
                    id: 'audit-export-txt',
                    type: 'button',
                    className: 'btn btn--ghost',
                    text: 'Exportar TXT',
                    onClick: () => {
                        const ex = exportContentControlled({
                            content: formatAuditReportAsText(report),
                            mimeType: 'text/plain;charset=utf-8',
                            filename: buildExportFilename('audit', {
                                vendor: report.targetProfile.vendor,
                                irId: report.irId,
                                ext: 'txt'
                            })
                        });
                        viewState.exportNote = ex.ok ? `Exportado ${ex.value.filename} (${ex.value.byteSize} bytes).` : null;
                        viewState.errors = ex.ok ? [] : ex.errors.map((e) => `[${e.code}] ${e.message}`);
                        draw();
                    }
                })
            )
        );

        const findingsCard = el('section', { className: 'card section-card' }, exportBar, filterBar, tableWrap);
        container.appendChild(findingsCard);

        if (viewState.exportNote) {
            container.appendChild(createAlertBox({ kind: 'info', title: 'Exportación completada', messages: [viewState.exportNote] }));
        }

        if (selectedFinding) {
            const safeRefs = (selectedFinding.docReferences || []).map((r) => {
                const isSafeHttps = typeof r.officialUrl === 'string' && /^https:\/\//i.test(r.officialUrl);
                return el(
                    'li',
                    {},
                    el('strong', { text: `${r.publisher}: ${r.documentTitle} (${r.sectionOrCommand}) ` }),
                    isSafeHttps
                        ? el('a', {
                            className: 'ext-link',
                            text: '[Documentación oficial]',
                            attrs: { href: r.officialUrl, target: '_blank', rel: 'noopener noreferrer' }
                        })
                        : el('span', { className: 'muted-note', text: `[Referencia pendiente: ${r.sourceVerification}]` })
                );
            });

            const detailPanel = el(
                'section',
                { id: 'audit-detail-panel', className: 'card section-card detail-panel' },
                el(
                    'div',
                    { className: 'card-head-row' },
                    el('h3', { className: 'section-title', text: `Detalle de hallazgo: ${selectedFinding.ruleId}` }),
                    el(
                        'div',
                        { className: 'action-row' },
                        createBadge(`Capacidad: ${selectedFinding.capabilityStatus}`, selectedFinding.capabilityVerified ? 'pass' : 'provisional'),
                        createBadge(selectedFinding.capabilityVerified ? 'Verificada' : 'Sin evidencia reproducible', selectedFinding.capabilityVerified ? 'pass' : 'warning')
                    )
                ),
                el('p', { text: selectedFinding.description }),
                el(
                    'dl',
                    { className: 'detail-list' },
                    el('dt', { text: 'Justificación determinista' }),
                    el('dd', { text: selectedFinding.justification }),
                    el('dt', { text: 'Recomendación' }),
                    el('dd', { text: selectedFinding.recommendation }),
                    el('dt', { text: 'Evidencia y procedencia segura (sin secretos)' }),
                    el('dd', {}, el('pre', { className: 'code-preview code-preview--compact', text: JSON.stringify({ evidence: selectedFinding.evidence, provenance: selectedFinding.provenance }, null, 2) })),
                    el('dt', { text: 'Referencias documentales' }),
                    el('dd', {}, safeRefs.length > 0 ? el('ul', { className: 'ref-list' }, ...safeRefs) : el('span', { text: 'Sin referencia asociada.' }))
                )
            );
            container.appendChild(detailPanel);
        }
    }

    draw();
}
