/**
 * Almacén en memoria de la sesión actual (sin secretos literales y sin almacenamiento persistente automático).
 * Mantiene los documentos IR importados/construidos, auditorías, comparaciones y bitácora de actividad.
 */

export function createSessionStore() {
    const subscribers = new Set();

    const state = {
        activeView: 'dashboard',
        matricesLoaded: false,
        matricesError: null,
        capabilityRegistry: null,
        vendorProfiles: [],
        capabilitiesCatalog: [],
        documents: [],
        selectedAuditIrId: null,
        selectedCompareBaseId: null,
        selectedCompareTargetId: null,
        lastBuildOutcome: null,
        lastImportOutcome: null,
        lastAuditReport: null,
        lastComparisonResult: null,
        auditCount: 0,
        comparisonCount: 0,
        activityLog: []
    };

    function notify() {
        for (const fn of subscribers) {
            fn(state);
        }
    }

    function pushActivity(kind, summary) {
        const entry = {
            id: `act-${state.activityLog.length + 1}`,
            timestamp: new Date().toISOString(),
            kind,
            summary
        };
        state.activityLog = [entry, ...state.activityLog].slice(0, 20);
    }

    return Object.freeze({
        getState() {
            return state;
        },

        subscribe(listener) {
            subscribers.add(listener);
            return () => subscribers.delete(listener);
        },

        setActiveView(viewId) {
            state.activeView = viewId;
            notify();
        },

        setCapabilityData({ registry, vendorProfiles, capabilitiesCatalog, error = null }) {
            state.capabilityRegistry = registry || null;
            state.vendorProfiles = vendorProfiles || [];
            state.capabilitiesCatalog = capabilitiesCatalog || [];
            state.matricesLoaded = Boolean(registry && !error);
            state.matricesError = error || null;
            if (state.matricesLoaded) {
                pushActivity(
                    'capabilities',
                    `Matrices cargadas (${state.capabilitiesCatalog.length} capacidades registradas, ${state.vendorProfiles.reduce((acc, p) => acc + p.stats.verifiedCount, 0)} verificadas).`
                );
            }
            notify();
        },

        upsertDocument(record) {
            const existingIdx = state.documents.findIndex((d) => d.id === record.id);
            if (existingIdx >= 0) {
                const copy = [...state.documents];
                copy[existingIdx] = record;
                state.documents = copy;
            } else {
                state.documents = [record, ...state.documents];
            }
            if (!state.selectedAuditIrId) {
                state.selectedAuditIrId = record.id;
            }
            if (!state.selectedCompareBaseId) {
                state.selectedCompareBaseId = record.id;
            } else if (!state.selectedCompareTargetId && state.selectedCompareBaseId !== record.id) {
                state.selectedCompareTargetId = record.id;
            }
            pushActivity(record.originKind, `${record.label} (${record.vendor}/${record.osFamily} ${record.osVersion}) añadido a la sesión.`);
            notify();
        },

        setAuditSelectionAndResult(irId, auditReport) {
            state.selectedAuditIrId = irId;
            if (auditReport) {
                state.lastAuditReport = auditReport;
                state.auditCount += 1;
                pushActivity(
                    'audit',
                    `Auditoría ejecutada sobre "${auditReport.irId}": ${auditReport.summary.byStatus.fail} fallo(s), ${auditReport.summary.byStatus['not-evaluable']} no evaluable(s).`
                );
            }
            notify();
        },

        setComparisonSelectionAndResult(baseId, targetId, comparisonResult) {
            if (baseId !== undefined) state.selectedCompareBaseId = baseId;
            if (targetId !== undefined) state.selectedCompareTargetId = targetId;
            if (comparisonResult) {
                state.lastComparisonResult = comparisonResult;
                state.comparisonCount += 1;
                const rep = comparisonResult.comparisonReport || comparisonResult;
                pushActivity(
                    'compare',
                    `Comparación "${rep.baselineMeta.irId}" vs "${rep.targetMeta.irId}": ${rep.summary.byChangeType.modified} mod., ${rep.summary.byChangeType.added} añ., ${rep.summary.byChangeType.removed} elim.`
                );
            }
            notify();
        },

        setBuildOutcome(outcome, docRecord = null) {
            state.lastBuildOutcome = outcome;
            if (docRecord) {
                const existingIdx = state.documents.findIndex((d) => d.id === docRecord.id);
                if (existingIdx >= 0) {
                    const copy = [...state.documents];
                    copy[existingIdx] = docRecord;
                    state.documents = copy;
                } else {
                    state.documents = [docRecord, ...state.documents];
                }
                if (!state.selectedAuditIrId) state.selectedAuditIrId = docRecord.id;
                if (!state.selectedCompareBaseId) {
                    state.selectedCompareBaseId = docRecord.id;
                } else if (!state.selectedCompareTargetId && state.selectedCompareBaseId !== docRecord.id) {
                    state.selectedCompareTargetId = docRecord.id;
                }
                pushActivity(docRecord.originKind, `${docRecord.label} (${docRecord.vendor}/${docRecord.osFamily} ${docRecord.osVersion}) añadido a la sesión.`);
            }
            notify();
        },

        setImportOutcome(outcome, docRecord = null) {
            state.lastImportOutcome = outcome;
            if (docRecord) {
                const existingIdx = state.documents.findIndex((d) => d.id === docRecord.id);
                if (existingIdx >= 0) {
                    const copy = [...state.documents];
                    copy[existingIdx] = docRecord;
                    state.documents = copy;
                } else {
                    state.documents = [docRecord, ...state.documents];
                }
                if (!state.selectedAuditIrId) state.selectedAuditIrId = docRecord.id;
                if (!state.selectedCompareBaseId) {
                    state.selectedCompareBaseId = docRecord.id;
                } else if (!state.selectedCompareTargetId && state.selectedCompareBaseId !== docRecord.id) {
                    state.selectedCompareTargetId = docRecord.id;
                }
                pushActivity(docRecord.originKind, `${docRecord.label} (${docRecord.vendor}/${docRecord.osFamily} ${docRecord.osVersion}) añadido a la sesión.`);
            }
            notify();
        },

        clearSessionDocuments() {
            state.documents = [];
            state.selectedAuditIrId = null;
            state.selectedCompareBaseId = null;
            state.selectedCompareTargetId = null;
            state.lastBuildOutcome = null;
            state.lastImportOutcome = null;
            state.lastAuditReport = null;
            state.lastComparisonResult = null;
            pushActivity('session', 'Configuraciones, auditorías y comparaciones en memoria de sesión eliminadas.');
            notify();
        }
    });
}
