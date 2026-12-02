import { COMPLETENESS_STATES, KNOWLEDGE_STATES, SUPPORTED_VENDORS } from '../../core/ir/ir-schema.js';
import {
    buildIrFromGuidedDraft,
    buildGenerationAuthorizedPlan,
    buildAndGenerateConfig
} from '../../core/builder/config-builder.js';
import { exportIrDocumentControlled } from '../../infrastructure/export/file-exporter.js';
import { clearElement, createAlertBox, createBadge, el } from '../utils/dom-helpers.js';

let builderUiSeq = 0;

function selectFieldRow({ id, labelText, options, currentVal, onChange }) {
    const select = el(
        'select',
        { id, className: 'form-control' },
        ...options.map((opt) => {
            const o = el('option', { value: opt.value, text: opt.label });
            if (opt.value === currentVal) {
                o.selected = true;
            }
            return o;
        })
    );
    select.addEventListener('change', () => onChange(select.value));
    return el(
        'div',
        { className: 'form-field' },
        el('label', { forId: id, className: 'form-label', text: labelText }),
        select
    );
}

function inputFieldRow({ id, labelText, value, placeholder = '', onInput, type = 'text' }) {
    const input = el('input', {
        id,
        type,
        className: 'form-control',
        value,
        placeholder
    });
    input.addEventListener('input', () => onInput(input.value));
    return el(
        'div',
        { className: 'form-field' },
        el('label', { forId: id, className: 'form-label', text: labelText }),
        input
    );
}

/**
 * Vista interactiva del Constructor Guiado + Validación GenerationGate.
 */
export function renderBuilderView(container, { store, onNavigate }) {
    const draftState = {
        label: 'Configuracion-Guiada-01',
        vendor: SUPPORTED_VENDORS.CISCO,
        osFamily: 'ios',
        osVersion: '15.5(1)S',
        hardwareFamily: 'Catalyst-L2',
        licenseTier: 'universalk9',
        completeness: COMPLETENESS_STATES.PARTIAL,
        // Campos Cisco
        ciscoSsh: '2',
        ciscoHttp: 'false',
        ciscoVty: 'ssh',
        ciscoPwEnc: 'true',
        ciscoAaa: 'unknown',
        ciscoEnableAlg: 'scrypt',
        ciscoLoggingHost: '',
        ciscoNtpServer: '',
        // Campos MikroTik
        mtSshCrypto: 'true',
        mtServicesPreset: 'ssh-restricted',
        mtAaaPreset: 'unknown',
        mtBridgeVlan: 'yes',
        mtHwOffload: 'unknown',
        mtFirewall: 'input-drop'
    };

    function nextBuilderIrId() {
        builderUiSeq += 1;
        return `builder-${builderUiSeq}`;
    }

    function buildDraftEntries() {
        const fields = [];
        if (draftState.vendor === SUPPORTED_VENDORS.CISCO) {
            if (draftState.ciscoSsh === 'unknown') {
                fields.push({ controlId: 'ui-ssh', domain: 'managementAccess', field: 'sshVersion', knowledgeState: KNOWLEDGE_STATES.UNKNOWN });
            } else if (draftState.ciscoSsh === 'null') {
                fields.push({ controlId: 'ui-ssh', domain: 'managementAccess', field: 'sshVersion', disabled: true });
            } else {
                fields.push({ controlId: 'ui-ssh', domain: 'managementAccess', field: 'sshVersion', value: Number.parseInt(draftState.ciscoSsh, 10), valueType: 'integer' });
            }

            if (draftState.ciscoHttp === 'unknown') {
                fields.push({ controlId: 'ui-http', domain: 'managementAccess', field: 'httpEnabled', knowledgeState: KNOWLEDGE_STATES.UNKNOWN });
            } else if (draftState.ciscoHttp === 'null') {
                fields.push({ controlId: 'ui-http', domain: 'managementAccess', field: 'httpEnabled', disabled: true });
            } else {
                fields.push({ controlId: 'ui-http', domain: 'managementAccess', field: 'httpEnabled', value: draftState.ciscoHttp === 'true', valueType: 'boolean' });
            }

            if (draftState.ciscoVty === 'ssh') {
                fields.push({ controlId: 'ui-vty', domain: 'managementAccess', field: 'vtyTransportInput', value: { firstLine: 0, lastLine: 4, protocols: ['ssh'] } });
            } else if (draftState.ciscoVty === 'telnet-ssh') {
                fields.push({ controlId: 'ui-vty', domain: 'managementAccess', field: 'vtyTransportInput', value: { firstLine: 0, lastLine: 4, protocols: ['telnet', 'ssh'] } });
            } else if (draftState.ciscoVty === 'null') {
                fields.push({ controlId: 'ui-vty', domain: 'managementAccess', field: 'vtyTransportInput', disabled: true, nonSensitiveMetadata: { firstLine: 0, lastLine: 4 } });
            } else {
                fields.push({ controlId: 'ui-vty', domain: 'managementAccess', field: 'vtyTransportInput', knowledgeState: KNOWLEDGE_STATES.UNKNOWN });
            }

            if (draftState.ciscoPwEnc === 'true' || draftState.ciscoPwEnc === 'false') {
                fields.push({ controlId: 'ui-pwenc', domain: 'localAuthAndAaa', field: 'servicePasswordEncryption', value: draftState.ciscoPwEnc === 'true', valueType: 'boolean' });
            } else if (draftState.ciscoPwEnc === 'null') {
                fields.push({ controlId: 'ui-pwenc', domain: 'localAuthAndAaa', field: 'servicePasswordEncryption', disabled: true });
            } else {
                fields.push({ controlId: 'ui-pwenc', domain: 'localAuthAndAaa', field: 'servicePasswordEncryption', knowledgeState: KNOWLEDGE_STATES.UNKNOWN });
            }

            if (draftState.ciscoAaa === 'true' || draftState.ciscoAaa === 'false') {
                fields.push({ controlId: 'ui-aaa', domain: 'localAuthAndAaa', field: 'aaaNewModel', value: draftState.ciscoAaa === 'true', valueType: 'boolean' });
            } else if (draftState.ciscoAaa === 'null') {
                fields.push({ controlId: 'ui-aaa', domain: 'localAuthAndAaa', field: 'aaaNewModel', disabled: true });
            } else {
                fields.push({ controlId: 'ui-aaa', domain: 'localAuthAndAaa', field: 'aaaNewModel', knowledgeState: KNOWLEDGE_STATES.UNKNOWN });
            }

            if (draftState.ciscoEnableAlg !== 'unknown') {
                fields.push({
                    controlId: 'ui-enable-alg',
                    domain: 'localAuthAndAaa',
                    field: 'enableSecret',
                    isRedacted: true,
                    nonSensitiveMetadata: { algorithm: draftState.ciscoEnableAlg }
                });
            } else {
                fields.push({ controlId: 'ui-enable-alg', domain: 'localAuthAndAaa', field: 'enableSecret', knowledgeState: KNOWLEDGE_STATES.UNKNOWN });
            }

            if (draftState.ciscoLoggingHost.trim().length > 0) {
                fields.push({ controlId: 'ui-log', domain: 'loggingAndNtp', field: 'loggingHost', value: draftState.ciscoLoggingHost.trim(), valueType: 'string' });
            }
            if (draftState.ciscoNtpServer.trim().length > 0) {
                fields.push({ controlId: 'ui-ntp', domain: 'loggingAndNtp', field: 'ntpServer', value: draftState.ciscoNtpServer.trim(), valueType: 'string' });
            }
        } else {
            if (draftState.mtSshCrypto === 'unknown') {
                fields.push({ controlId: 'ui-mt-ssh', domain: 'managementAccess', field: 'sshStrongCrypto', knowledgeState: KNOWLEDGE_STATES.UNKNOWN });
            } else if (draftState.mtSshCrypto === 'null') {
                fields.push({ controlId: 'ui-mt-ssh', domain: 'managementAccess', field: 'sshStrongCrypto', disabled: true });
            } else {
                fields.push({ controlId: 'ui-mt-ssh', domain: 'managementAccess', field: 'sshStrongCrypto', value: draftState.mtSshCrypto === 'true', valueType: 'boolean' });
            }

            if (draftState.mtServicesPreset === 'ssh-restricted') {
                fields.push({
                    controlId: 'ui-mt-svc',
                    domain: 'managementAccess',
                    field: 'ipServices',
                    value: [
                        { name: 'telnet', disabled: true },
                        { name: 'www', disabled: true },
                        { name: 'ssh', disabled: false, address: ['10.10.0.0/24'] }
                    ]
                });
            } else if (draftState.mtServicesPreset === 'telnet-open') {
                fields.push({
                    controlId: 'ui-mt-svc',
                    domain: 'managementAccess',
                    field: 'ipServices',
                    value: [{ name: 'telnet', disabled: false }]
                });
            } else {
                fields.push({ controlId: 'ui-mt-svc', domain: 'managementAccess', field: 'ipServices', knowledgeState: KNOWLEDGE_STATES.UNKNOWN });
            }

            if (draftState.mtAaaPreset === 'radius-acc') {
                fields.push({
                    controlId: 'ui-mt-aaa',
                    domain: 'localAuthAndAaa',
                    field: 'managementAaa',
                    value: { useRadius: true, accounting: true, defaultGroup: 'read' }
                });
            } else if (draftState.mtAaaPreset === 'radius-full') {
                fields.push({
                    controlId: 'ui-mt-aaa',
                    domain: 'localAuthAndAaa',
                    field: 'managementAaa',
                    value: { useRadius: true, accounting: false, defaultGroup: 'full' }
                });
            } else {
                fields.push({ controlId: 'ui-mt-aaa', domain: 'localAuthAndAaa', field: 'managementAaa', knowledgeState: KNOWLEDGE_STATES.UNKNOWN });
            }

            if (draftState.mtBridgeVlan === 'yes' || draftState.mtBridgeVlan === 'no') {
                fields.push({
                    controlId: 'ui-mt-br',
                    domain: 'interfacesAndSegmentation',
                    field: 'bridgeVlanFiltering',
                    value: { bridgeName: 'br0', vlanFiltering: draftState.mtBridgeVlan === 'yes', ports: ['ether1'], vlans: [], vlanInterfaces: [] }
                });
            } else {
                fields.push({ controlId: 'ui-mt-br', domain: 'interfacesAndSegmentation', field: 'bridgeVlanFiltering', knowledgeState: KNOWLEDGE_STATES.UNKNOWN });
            }

            if (draftState.mtHwOffload === 'yes' || draftState.mtHwOffload === 'no') {
                fields.push({
                    controlId: 'ui-mt-hw',
                    domain: 'interfacesAndSegmentation',
                    field: 'bridgeVlanHardwareOffload',
                    value: { bridgeName: 'br0', interface: 'ether1', hw: draftState.mtHwOffload === 'yes' }
                });
            } else {
                fields.push({ controlId: 'ui-mt-hw', domain: 'interfacesAndSegmentation', field: 'bridgeVlanHardwareOffload', knowledgeState: KNOWLEDGE_STATES.UNKNOWN });
            }

            if (draftState.mtFirewall === 'input-drop') {
                fields.push({
                    controlId: 'ui-mt-fw',
                    domain: 'l3Filtering',
                    field: 'firewallFilter',
                    value: [{ chain: 'input', action: 'drop', inInterface: 'ether1' }]
                });
            } else if (draftState.mtFirewall === 'forward-only') {
                fields.push({
                    controlId: 'ui-mt-fw',
                    domain: 'l3Filtering',
                    field: 'firewallFilter',
                    value: [{ chain: 'forward', action: 'accept' }]
                });
            } else {
                fields.push({ controlId: 'ui-mt-fw', domain: 'l3Filtering', field: 'firewallFilter', knowledgeState: KNOWLEDGE_STATES.UNKNOWN });
            }
        }
        return fields;
    }

    function executeBuilder() {
        const irId = nextBuilderIrId();
        const draftRes = buildIrFromGuidedDraft({
            irId,
            createdAt: new Date().toISOString(),
            completeness: draftState.completeness,
            targetProfile: {
                vendor: draftState.vendor,
                osFamily: draftState.osFamily,
                osVersion: draftState.osVersion.trim(),
                hardwareFamily: draftState.hardwareFamily.trim() || null,
                licenseTier: draftState.licenseTier.trim() || null
            },
            fields: buildDraftEntries()
        });

        if (!draftRes.ok) {
            store.setBuildOutcome({
                result: null,
                errors: draftRes.errors.map((e) => `[${e.code}] ${e.message}${e.path ? ` (${e.path})` : ''}`),
                statusMessage: null
            });
            return;
        }

        const doc = draftRes.value.document;
        const registry = store.getState().capabilityRegistry;
        if (!registry) {
            store.setBuildOutcome({
                result: null,
                errors: ['CapabilityRegistry no inicializado; no es posible evaluar GenerationGate.'],
                statusMessage: null
            });
            return;
        }

        const planGateRes = buildGenerationAuthorizedPlan(doc, registry, {
            requireComplete: false,
            strictUnknown: false,
            enforceGate: false
        });
        if (!planGateRes.ok) {
            store.setBuildOutcome({
                result: null,
                errors: planGateRes.errors.map((e) => `[${e.code}] ${e.message}`),
                statusMessage: null
            });
            return;
        }

        const strictGenRes = buildAndGenerateConfig(doc, registry, {
            requireComplete: false,
            strictUnknown: false
        });

        const buildResult = {
            document: doc,
            plan: planGateRes.value.plan,
            gateEvaluation: planGateRes.value.generationGate,
            generationResult: strictGenRes
        };

        const statusMessage = strictGenRes.ok
            ? 'IR construida y generación autorizada.'
            : 'IR construida y validada. GenerationGate bloqueó la emisión CLI porque las capacidades reales siguen sin verificación reproducible.';

        store.setBuildOutcome(
            { result: buildResult, errors: [], statusMessage },
            {
                id: doc.sourceMetadata.irId,
                label: draftState.label.trim() || doc.sourceMetadata.irId,
                originKind: 'builder',
                vendor: doc.sourceMetadata.targetProfile.vendor,
                osFamily: doc.sourceMetadata.targetProfile.osFamily,
                osVersion: doc.sourceMetadata.targetProfile.osVersion,
                completeness: doc.sourceMetadata.completeness,
                document: doc,
                importWarnings: []
            }
        );
    }

    function draw() {
        clearElement(container);

        const header = el(
            'div',
            { className: 'view-header' },
            el('h2', { className: 'view-title', text: 'Constructor Guiado e Inspección GenerationGate' }),
            el('p', {
                className: 'view-subtitle',
                text: 'Construye documentos IR validados respetando estados present, null (negación) y unknown. Ningún comando CLI se genera sin capacidades verificadas.'
            })
        );

        const vendorSelect = selectFieldRow({
            id: 'builder-vendor',
            labelText: 'Fabricante y Sistema Operativo',
            currentVal: draftState.vendor,
            options: [
                { value: SUPPORTED_VENDORS.CISCO, label: 'Cisco IOS (15.x)' },
                { value: SUPPORTED_VENDORS.MIKROTIK, label: 'MikroTik RouterOS (7.x)' }
            ],
            onChange: (val) => {
                draftState.vendor = val;
                if (val === SUPPORTED_VENDORS.CISCO) {
                    draftState.osFamily = 'ios';
                    draftState.osVersion = '15.5(1)S';
                    draftState.hardwareFamily = 'Catalyst-L2';
                    draftState.licenseTier = 'universalk9';
                } else {
                    draftState.osFamily = 'routeros';
                    draftState.osVersion = '7.16';
                    draftState.hardwareFamily = '88E6393X';
                    draftState.licenseTier = '';
                }
                draw();
            }
        });

        const platformFields = el(
            'div',
            { className: 'form-grid' },
            inputFieldRow({
                id: 'builder-label',
                labelText: 'Etiqueta de configuración',
                value: draftState.label,
                onInput: (v) => { draftState.label = v; }
            }),
            vendorSelect,
            inputFieldRow({
                id: 'builder-version',
                labelText: 'Versión objetivo',
                value: draftState.osVersion,
                placeholder: draftState.vendor === 'cisco' ? 'Ej: 15.5(1)S o 15.3(3)M' : 'Ej: 7.16',
                onInput: (v) => { draftState.osVersion = v; }
            }),
            inputFieldRow({
                id: 'builder-hw',
                labelText: 'Hardware / Switch chip (opcional)',
                value: draftState.hardwareFamily,
                placeholder: draftState.vendor === 'cisco' ? 'Catalyst-L2 o router-l3' : '88E6393X o CRS1xx',
                onInput: (v) => { draftState.hardwareFamily = v; }
            }),
            draftState.vendor === SUPPORTED_VENDORS.CISCO
                ? inputFieldRow({
                    id: 'builder-license',
                    labelText: 'Paquete / Licencia (Cisco)',
                    value: draftState.licenseTier,
                    placeholder: 'universalk9 o no-k9',
                    onInput: (v) => { draftState.licenseTier = v; }
                })
                : null,
            selectFieldRow({
                id: 'builder-completeness',
                labelText: 'Completitud declarada',
                currentVal: draftState.completeness,
                options: [
                    { value: COMPLETENESS_STATES.PARTIAL, label: 'partial (fragmento guiado)' },
                    { value: COMPLETENESS_STATES.COMPLETE, label: 'complete (configuración completa)' }
                ],
                onChange: (v) => { draftState.completeness = v; }
            })
        );

        const dynamicControls = draftState.vendor === SUPPORTED_VENDORS.CISCO
            ? el(
                'div',
                { className: 'form-grid' },
                selectFieldRow({
                    id: 'cisco-ssh',
                    labelText: 'SSH Versión',
                    currentVal: draftState.ciscoSsh,
                    options: [
                        { value: '2', label: 'ip ssh version 2' },
                        { value: '1', label: 'ip ssh version 1 (inseguro)' },
                        { value: 'null', label: 'no ip ssh version (negado)' },
                        { value: 'unknown', label: 'unknown (sin evidencia)' }
                    ],
                    onChange: (v) => { draftState.ciscoSsh = v; }
                }),
                selectFieldRow({
                    id: 'cisco-http',
                    labelText: 'Servidor HTTP claro',
                    currentVal: draftState.ciscoHttp,
                    options: [
                        { value: 'false', label: 'Deshabilitado (false)' },
                        { value: 'true', label: 'Habilitado (ip http server)' },
                        { value: 'null', label: 'no ip http server (negado)' },
                        { value: 'unknown', label: 'unknown (sin evidencia)' }
                    ],
                    onChange: (v) => { draftState.ciscoHttp = v; }
                }),
                selectFieldRow({
                    id: 'cisco-vty',
                    labelText: 'Líneas VTY transport input (0 4)',
                    currentVal: draftState.ciscoVty,
                    options: [
                        { value: 'ssh', label: 'transport input ssh' },
                        { value: 'telnet-ssh', label: 'transport input telnet ssh' },
                        { value: 'null', label: 'no transport input (negado)' },
                        { value: 'unknown', label: 'unknown' }
                    ],
                    onChange: (v) => { draftState.ciscoVty = v; }
                }),
                selectFieldRow({
                    id: 'cisco-pwenc',
                    labelText: 'service password-encryption',
                    currentVal: draftState.ciscoPwEnc,
                    options: [
                        { value: 'true', label: 'Activado (true)' },
                        { value: 'null', label: 'Desactivado / negado' },
                        { value: 'unknown', label: 'unknown' }
                    ],
                    onChange: (v) => { draftState.ciscoPwEnc = v; }
                }),
                selectFieldRow({
                    id: 'cisco-aaa',
                    labelText: 'aaa new-model',
                    currentVal: draftState.ciscoAaa,
                    options: [
                        { value: 'unknown', label: 'unknown (sin evidencia)' },
                        { value: 'true', label: 'Activado (true)' },
                        { value: 'null', label: 'Negado (no aaa new-model)' }
                    ],
                    onChange: (v) => { draftState.ciscoAaa = v; }
                }),
                selectFieldRow({
                    id: 'cisco-enable-alg',
                    labelText: 'Enable algorithm-type (metadato redactado)',
                    currentVal: draftState.ciscoEnableAlg,
                    options: [
                        { value: 'scrypt', label: 'scrypt (Tipo 9 — >= 15.3(3)M3)' },
                        { value: 'sha256', label: 'sha256 (Tipo 8 — >= 15.3(3)M3)' },
                        { value: 'md5', label: 'md5 (débil)' },
                        { value: 'unknown', label: 'unknown' }
                    ],
                    onChange: (v) => { draftState.ciscoEnableAlg = v; }
                }),
                inputFieldRow({
                    id: 'cisco-log-host',
                    labelText: 'Syslog remoto (logging host, opcional)',
                    value: draftState.ciscoLoggingHost,
                    placeholder: 'Ej: 192.0.2.50',
                    onInput: (v) => { draftState.ciscoLoggingHost = v; }
                }),
                inputFieldRow({
                    id: 'cisco-ntp',
                    labelText: 'Servidor NTP (opcional)',
                    value: draftState.ciscoNtpServer,
                    placeholder: 'Ej: 192.0.2.10',
                    onInput: (v) => { draftState.ciscoNtpServer = v; }
                })
            )
            : el(
                'div',
                { className: 'form-grid' },
                selectFieldRow({
                    id: 'mt-ssh-crypto',
                    labelText: '/ip/ssh strong-crypto',
                    currentVal: draftState.mtSshCrypto,
                    options: [
                        { value: 'true', label: 'strong-crypto=yes' },
                        { value: 'false', label: 'strong-crypto=no' },
                        { value: 'null', label: 'negado' },
                        { value: 'unknown', label: 'unknown' }
                    ],
                    onChange: (v) => { draftState.mtSshCrypto = v; }
                }),
                selectFieldRow({
                    id: 'mt-services',
                    labelText: '/ip/service',
                    currentVal: draftState.mtServicesPreset,
                    options: [
                        { value: 'ssh-restricted', label: 'telnet/www disabled + ssh acotado' },
                        { value: 'telnet-open', label: 'telnet enabled (inseguro)' },
                        { value: 'unknown', label: 'unknown' }
                    ],
                    onChange: (v) => { draftState.mtServicesPreset = v; }
                }),
                selectFieldRow({
                    id: 'mt-aaa',
                    labelText: '/user/aaa',
                    currentVal: draftState.mtAaaPreset,
                    options: [
                        { value: 'unknown', label: 'unknown' },
                        { value: 'radius-acc', label: 'use-radius=yes + accounting=yes + read' },
                        { value: 'radius-full', label: 'use-radius=yes + default-group=full' }
                    ],
                    onChange: (v) => { draftState.mtAaaPreset = v; }
                }),
                selectFieldRow({
                    id: 'mt-bridge',
                    labelText: 'Bridge VLAN Filtering',
                    currentVal: draftState.mtBridgeVlan,
                    options: [
                        { value: 'yes', label: 'vlan-filtering=yes' },
                        { value: 'no', label: 'vlan-filtering=no' },
                        { value: 'unknown', label: 'unknown' }
                    ],
                    onChange: (v) => { draftState.mtBridgeVlan = v; }
                }),
                selectFieldRow({
                    id: 'mt-hw',
                    labelText: 'Bridge VLAN Hardware Offload',
                    currentVal: draftState.mtHwOffload,
                    options: [
                        { value: 'unknown', label: 'unknown' },
                        { value: 'yes', label: 'hw=yes' },
                        { value: 'no', label: 'hw=no' }
                    ],
                    onChange: (v) => { draftState.mtHwOffload = v; }
                }),
                selectFieldRow({
                    id: 'mt-fw',
                    labelText: '/ip/firewall/filter',
                    currentVal: draftState.mtFirewall,
                    options: [
                        { value: 'input-drop', label: 'chain=input action=drop' },
                        { value: 'forward-only', label: 'solo forward (sin input drop)' },
                        { value: 'unknown', label: 'unknown' }
                    ],
                    onChange: (v) => { draftState.mtFirewall = v; }
                })
            );

        const formCard = el(
            'form',
            { className: 'card section-card' },
            el('h3', { className: 'section-title', text: '1. Perfil de equipo y parámetros' }),
            platformFields,
            el('h3', { className: 'section-title', text: '2. Controles por dominio' }),
            dynamicControls,
            el(
                'div',
                { className: 'action-row' },
                el('button', {
                    id: 'builder-submit-btn',
                    type: 'submit',
                    className: 'btn btn--primary',
                    text: 'Construir IR y evaluar GenerationGate'
                })
            )
        );
        formCard.addEventListener('submit', (ev) => {
            ev.preventDefault();
            executeBuilder();
        });

        container.append(header, formCard);

        const outcome = store.getState().lastBuildOutcome;
        const lastErrorMessages = outcome ? outcome.errors : [];
        const lastBuildResult = outcome ? outcome.result : null;
        const lastStatusMessage = outcome ? outcome.statusMessage : null;

        if (lastErrorMessages.length > 0) {
            container.appendChild(createAlertBox({
                kind: 'error',
                title: 'Validación fallida',
                messages: lastErrorMessages
            }));
        }

        if (lastBuildResult) {
            const gate = lastBuildResult.gateEvaluation;
            const gen = lastBuildResult.generationResult;
            const blockedReasons = (gate.blockedFields || []).slice(0, 6).map((b) =>
                `${b.path}: ${b.message || b.reason}`
            );

            container.appendChild(
                createAlertBox({
                    kind: gen.ok ? 'pass' : 'warning',
                    title: gen.ok ? 'Generación autorizada' : 'GenerationGate bloqueó la generación CLI',
                    messages: gen.ok
                        ? [lastStatusMessage]
                        : [
                            lastStatusMessage,
                            ...(blockedReasons.length > 0 ? blockedReasons : gen.errors.map((e) => `[${e.code}] ${e.message}`))
                        ]
                })
            );

            const resultCard = el(
                'section',
                { className: 'card section-card' },
                el(
                    'div',
                    { className: 'card-head-row' },
                    el('h3', { className: 'section-title', text: 'Vista previa de IR construida' }),
                    el(
                        'div',
                        { className: 'action-row' },
                        el('button', {
                            type: 'button',
                            className: 'btn btn--secondary',
                            text: 'Auditar esta IR',
                            onClick: () => onNavigate('audit')
                        }),
                        el('button', {
                            id: 'builder-export-ir-btn',
                            type: 'button',
                            className: 'btn btn--ghost',
                            text: 'Exportar IR JSON',
                            onClick: () => {
                                const ex = exportIrDocumentControlled(lastBuildResult.document);
                                store.setBuildOutcome({
                                    ...outcome,
                                    exportNote: ex.ok ? `Exportado ${ex.value.filename} (${ex.value.byteSize} bytes).` : null,
                                    exportErrors: ex.ok ? [] : ex.errors.map((e) => `[${e.code}] ${e.message}`)
                                });
                            }
                        })
                    )
                ),
                outcome.exportErrors && outcome.exportErrors.length > 0
                    ? createAlertBox({ kind: 'error', title: 'Error de exportación', messages: outcome.exportErrors })
                    : (outcome.exportNote ? createAlertBox({ kind: 'info', title: 'Exportación IR completada', messages: [outcome.exportNote] }) : null),
                el('pre', {
                    id: 'builder-ir-preview',
                    className: 'code-preview',
                    text: JSON.stringify(lastBuildResult.document, null, 2)
                })
            );
            container.appendChild(resultCard);
        }
    }

    draw();
}
