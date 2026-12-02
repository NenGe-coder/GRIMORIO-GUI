import { OPERATIONAL_LIMITS } from '../../core/common/limits.js';
import { SUPPORTED_VENDORS } from '../../core/ir/ir-schema.js';
import {
    importCliConfigText,
    importJsonIrText,
    readLocalBrowserFileControlled
} from '../../core/importer/config-importer.js';
import { exportIrDocumentControlled } from '../../infrastructure/export/file-exporter.js';
import { clearElement, createAlertBox, createBadge, el } from '../utils/dom-helpers.js';

let importerUiSeq = 0;

/**
 * Vista de Importador Local Controlado (archivos File/Blob o texto CLI/JSON IR).
 */
export function renderImporterView(container, { store, onNavigate }) {
    const formState = {
        inputKind: 'cli',
        label: 'Configuracion-Importada',
        vendor: SUPPORTED_VENDORS.CISCO,
        osFamily: 'ios',
        osVersion: '15.5(1)S',
        hardwareFamily: 'Catalyst-L2',
        licenseTier: 'universalk9',
        sourceMode: 'fragment',
        rawText: '',
        progressState: 'idle',
        statusNote: 'Esperando configuración local.',
        errors: [],
        importOutput: null
    };

    async function handleFileSelect(file) {
        if (!file) {
            return;
        }
        formState.progressState = 'reading';
        formState.statusNote = 'Leyendo archivo local verificando límites...';
        formState.errors = [];
        draw();

        const maxBytes = formState.inputKind === 'json'
            ? OPERATIONAL_LIMITS.JSON_IR_MAX_BYTES
            : OPERATIONAL_LIMITS.CLI_MAX_BYTES;
        const readRes = await readLocalBrowserFileControlled(file, { maxBytes });

        if (!readRes.ok) {
            formState.progressState = 'error';
            formState.statusNote = 'Error leyendo el archivo local.';
            formState.errors = readRes.errors.map((e) => `[${e.code}] ${e.message}`);
            draw();
            return;
        }

        formState.rawText = readRes.value.text;
        if (readRes.value.fileName) {
            formState.label = readRes.value.fileName.replace(/\.[^.]+$/, '');
        }
        formState.progressState = 'idle';
        formState.statusNote = `Archivo local cargado en memoria (${readRes.value.byteSize} bytes). Listo para analizar.`;
        draw();
    }

    function executeImport() {
        formState.progressState = 'parsing';
        formState.statusNote = 'Validando límites, redactando secretos y analizando...';

        importerUiSeq += 1;
        const irId = `imp-${importerUiSeq}`;
        const createdAt = new Date().toISOString();

        const res = formState.inputKind === 'json'
            ? importJsonIrText({ rawJsonText: formState.rawText })
            : importCliConfigText({
                irId,
                createdAt,
                rawText: formState.rawText,
                sourceMode: formState.sourceMode,
                targetProfile: {
                    vendor: formState.vendor,
                    osFamily: formState.osFamily,
                    osVersion: formState.osVersion.trim(),
                    hardwareFamily: formState.hardwareFamily.trim() || null,
                    licenseTier: formState.licenseTier.trim() || null
                }
            });

        if (!res.ok) {
            store.setImportOutcome({
                progressState: 'error',
                statusNote: 'Importación rechazada por validación o formato.',
                errors: res.errors.map((e) => `[${e.code}] ${e.message}${e.path ? ` (${e.path})` : ''}`),
                output: null
            });
            return;
        }

        const doc = res.value.document;
        store.setImportOutcome(
            {
                progressState: 'ready',
                statusNote: 'Configuración importada, redactada y convertida a IR v1.0.0.',
                errors: [],
                output: res.value
            },
            {
                id: doc.sourceMetadata.irId,
                label: formState.label.trim() || doc.sourceMetadata.irId,
                originKind: formState.inputKind === 'json' ? 'json-import' : 'cli-import',
                vendor: doc.sourceMetadata.targetProfile.vendor,
                osFamily: doc.sourceMetadata.targetProfile.osFamily,
                osVersion: doc.sourceMetadata.targetProfile.osVersion,
                completeness: doc.sourceMetadata.completeness,
                document: doc,
                importWarnings: res.value.warnings || []
            }
        );
    }

    function draw() {
        clearElement(container);

        const header = el(
            'div',
            { className: 'view-header' },
            el('h2', { className: 'view-title', text: 'Importador Local Controlado' }),
            el('p', {
                className: 'view-subtitle',
                text: 'Importación 100% local en navegador. Redacta credenciales antes de almacenar o mostrar cualquier nodo IR.'
            })
        );

        const kindSelect = el(
            'select',
            { id: 'imp-kind', className: 'form-control' },
            el('option', { value: 'cli', text: 'Texto / Archivo CLI (Cisco IOS o RouterOS)' }),
            el('option', { value: 'json', text: 'Documento JSON IR existente' })
        );
        kindSelect.value = formState.inputKind;
        kindSelect.addEventListener('change', () => {
            formState.inputKind = kindSelect.value;
            draw();
        });

        const vendorSelect = el(
            'select',
            { id: 'imp-vendor', className: 'form-control' },
            el('option', { value: SUPPORTED_VENDORS.CISCO, text: 'Cisco IOS (15.x)' }),
            el('option', { value: SUPPORTED_VENDORS.MIKROTIK, text: 'MikroTik RouterOS (7.x)' })
        );
        vendorSelect.value = formState.vendor;
        vendorSelect.addEventListener('change', () => {
            formState.vendor = vendorSelect.value;
            if (formState.vendor === SUPPORTED_VENDORS.CISCO) {
                formState.osFamily = 'ios';
                formState.osVersion = '15.5(1)S';
                formState.hardwareFamily = 'Catalyst-L2';
                formState.licenseTier = 'universalk9';
            } else {
                formState.osFamily = 'routeros';
                formState.osVersion = '7.16';
                formState.hardwareFamily = '88E6393X';
                formState.licenseTier = '';
            }
            draw();
        });

        const verInput = el('input', {
            id: 'imp-version',
            type: 'text',
            className: 'form-control',
            value: formState.osVersion
        });
        verInput.addEventListener('input', () => { formState.osVersion = verInput.value; });

        const hwInput = el('input', {
            id: 'imp-hw',
            type: 'text',
            className: 'form-control',
            value: formState.hardwareFamily,
            placeholder: formState.vendor === 'cisco' ? 'Catalyst-L2 / router-l3' : '88E6393X / CRS1xx'
        });
        hwInput.addEventListener('input', () => { formState.hardwareFamily = hwInput.value; });

        const modeSelect = el(
            'select',
            { id: 'imp-mode', className: 'form-control' },
            el('option', { value: 'fragment', text: 'fragment (fragmento parcial)' }),
            el('option', { value: 'full', text: 'full (exportación completa)' })
        );
        modeSelect.value = formState.sourceMode;
        modeSelect.addEventListener('change', () => { formState.sourceMode = modeSelect.value; });

        const labelInput = el('input', {
            id: 'imp-label',
            type: 'text',
            className: 'form-control',
            value: formState.label
        });
        labelInput.addEventListener('input', () => { formState.label = labelInput.value; });

        const fileInput = el('input', {
            id: 'imp-file',
            type: 'file',
            className: 'form-control',
            attrs: { accept: '.txt,.cfg,.conf,.rsc,.json' }
        });
        fileInput.addEventListener('change', () => {
            if (fileInput.files && fileInput.files[0]) {
                handleFileSelect(fileInput.files[0]);
            }
        });

        const textarea = el('textarea', {
            id: 'imp-textarea',
            className: 'form-control form-textarea',
            placeholder: formState.inputKind === 'json'
                ? 'Pega aquí un documento JSON IR v0.1.0 / v0.2.0 / v1.0.0...'
                : 'Pega aquí un bloque Cisco IOS 15.x o /export MikroTik RouterOS 7.x...',
            attrs: { rows: '9' }
        });
        textarea.value = formState.rawText;
        textarea.addEventListener('input', () => { formState.rawText = textarea.value; });

        const cliOptions = formState.inputKind === 'cli'
            ? [
                el('div', { className: 'form-field' }, el('label', { forId: 'imp-vendor', className: 'form-label', text: 'Fabricante' }), vendorSelect),
                el('div', { className: 'form-field' }, el('label', { forId: 'imp-version', className: 'form-label', text: 'Versión objetivo' }), verInput),
                el('div', { className: 'form-field' }, el('label', { forId: 'imp-hw', className: 'form-label', text: 'Hardware / Switch chip' }), hwInput),
                el('div', { className: 'form-field' }, el('label', { forId: 'imp-mode', className: 'form-label', text: 'Alcance de entrada' }), modeSelect)
            ]
            : [];

        const outcome = store.getState().lastImportOutcome;
        const activeProgressState = outcome ? outcome.progressState : formState.progressState;
        const activeStatusNote = outcome ? outcome.statusNote : formState.statusNote;
        const activeErrors = outcome ? outcome.errors : formState.errors;
        const activeImportOutput = outcome ? outcome.output : formState.importOutput;

        const form = el(
            'form',
            { className: 'card section-card' },
            el(
                'div',
                { className: 'form-grid' },
                el('div', { className: 'form-field' }, el('label', { forId: 'imp-label', className: 'form-label', text: 'Nombre en sesión' }), labelInput),
                el('div', { className: 'form-field' }, el('label', { forId: 'imp-kind', className: 'form-label', text: 'Formato de origen' }), kindSelect),
                ...cliOptions,
                el('div', { className: 'form-field' }, el('label', { forId: 'imp-file', className: 'form-label', text: 'Cargar archivo local' }), fileInput)
            ),
            el(
                'div',
                { className: 'form-field' },
                el('label', { forId: 'imp-textarea', className: 'form-label', text: 'Contenido de configuración (procesamiento local)' }),
                textarea
            ),
            el(
                'div',
                { className: 'action-row' },
                el('button', {
                    id: 'imp-submit-btn',
                    type: 'submit',
                    className: 'btn btn--primary',
                    text: 'Analizar e importar a IR'
                }),
                el('div', {
                    id: 'imp-progress-status',
                    className: 'status-pill',
                    attrs: { 'aria-live': 'polite' }
                }, createBadge(activeProgressState, activeProgressState === 'error' ? 'critical' : 'neutral'), el('span', { text: activeStatusNote }))
            )
        );
        form.addEventListener('submit', (ev) => {
            ev.preventDefault();
            executeImport();
        });

        container.append(header, form);

        if (activeErrors.length > 0) {
            container.appendChild(createAlertBox({
                kind: 'error',
                title: 'Errores durante la importación controlada',
                messages: activeErrors
            }));
        }

        if (activeImportOutput) {
            const out = activeImportOutput;
            const doc = out.document;

            if (out.warnings && out.warnings.length > 0) {
                container.appendChild(createAlertBox({
                    kind: 'warning',
                    title: 'Advertencias de completitud y seguridad',
                    messages: out.warnings
                }));
            }

            const pSum = out.parserSummary || null;
            const summaryCard = el(
                'section',
                { className: 'card section-card' },
                el(
                    'div',
                    { className: 'card-head-row' },
                    el('h3', { className: 'section-title', text: 'Resultado de importación' }),
                    el(
                        'div',
                        { className: 'action-row' },
                        el('button', {
                            id: 'imp-go-audit-btn',
                            type: 'button',
                            className: 'btn btn--primary',
                            text: 'Auditar configuración importada',
                            onClick: () => {
                                store.setAuditSelectionAndResult(doc.sourceMetadata.irId, null);
                                onNavigate('audit');
                            }
                        }),
                        el('button', {
                            type: 'button',
                            className: 'btn btn--secondary',
                            text: 'Ir al Comparador',
                            onClick: () => onNavigate('comparator')
                        }),
                        el('button', {
                            id: 'imp-export-ir-btn',
                            type: 'button',
                            className: 'btn btn--ghost',
                            text: 'Exportar IR JSON',
                            onClick: () => {
                                const ex = exportIrDocumentControlled(doc);
                                store.setImportOutcome({
                                    ...outcome,
                                    exportNote: ex.ok ? `Exportado ${ex.value.filename} (${ex.value.byteSize} bytes).` : null,
                                    exportErrors: ex.ok ? [] : ex.errors.map((e) => `[${e.code}] ${e.message}`)
                                });
                            }
                        })
                    )
                ),
                outcome && outcome.exportErrors && outcome.exportErrors.length > 0
                    ? createAlertBox({ kind: 'error', title: 'Error de exportación', messages: outcome.exportErrors })
                    : (outcome && outcome.exportNote ? createAlertBox({ kind: 'info', title: 'Exportación IR completada', messages: [outcome.exportNote] }) : null),
                el(
                    'div',
                    { className: 'kpi-grid' },
                    el('div', { className: 'mini-stat' }, el('span', { text: 'Completitud' }), createBadge(doc.sourceMetadata.completeness, doc.sourceMetadata.completeness === 'complete' ? 'pass' : 'warning')),
                    el('div', { className: 'mini-stat' }, el('span', { text: 'Declaraciones reconocidas' }), el('strong', { text: pSum ? String(pSum.statementsCount) : String(Object.keys(doc.sections).length) })),
                    el('div', { className: 'mini-stat' }, el('span', { text: 'Líneas no reconocidas' }), el('strong', { text: String(doc.unrecognizedLines.length) })),
                    el('div', { className: 'mini-stat' }, el('span', { text: 'Secretos redactados' }), el('strong', { text: String(doc.sourceMetadata.secretsRedactedCount) }))
                ),
                doc.unrecognizedLines.length > 0
                    ? el(
                        'div',
                        { className: 'sub-block' },
                        el('h4', { text: 'Líneas no reconocidas conservadas (sin descartar)' }),
                        el(
                            'ul',
                            { className: 'mono-list' },
                            ...doc.unrecognizedLines.map((u) => el('li', { text: `L${u.lineNumber}: ${u.redactedText}` }))
                        )
                    )
                    : null
            );
            container.appendChild(summaryCard);
        }
    }

    draw();
}
