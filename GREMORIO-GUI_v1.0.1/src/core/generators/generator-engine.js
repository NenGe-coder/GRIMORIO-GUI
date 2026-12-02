import { ERROR_CATEGORIES, createDomainError } from '../../core/common/errors.js';
import { err, isErr } from '../../core/common/result.js';
import { validateIrDocument } from '../../core/ir/ir-validator.js';
import { GENERATOR_ERROR_CODES } from './generator-common.js';
import { generateCiscoIosConfig } from './cisco-ios-generator.js';
import { generateMikroTikRosConfig } from './mikrotik-ros-generator.js';

/**
 * Despacha deterministamente hacia el generador tipado del fabricante objetivo
 * únicamente cuando existe autorización estricta de GenerationGate y validación IR.
 * @param {object} params
 * @param {unknown} params.irDocument
 * @param {object} params.authorizedGatePlan
 * @param {object | null} [params.capabilityRegistry]
 * @param {boolean} [params.rejectUnknownFields]
 * @returns {{ ok: true, value: Readonly<object> } | { ok: false, errors: readonly object[] }}
 */
export function generateConfigurationFromAuthorizedPlan({
    irDocument,
    authorizedGatePlan,
    capabilityRegistry = null,
    rejectUnknownFields = true
} = {}) {
    const irRes = validateIrDocument(irDocument);
    if (isErr(irRes)) {
        return irRes;
    }

    const profile = irRes.value.sourceMetadata.targetProfile;
    const vendor = String(profile.vendor).trim().toLowerCase();
    const osFamily = String(profile.osFamily).trim().toLowerCase();

    if (vendor === 'cisco' && osFamily === 'ios') {
        return generateCiscoIosConfig({
            irDocument: irRes.value,
            authorizedGatePlan,
            capabilityRegistry,
            rejectUnknownFields
        });
    }

    if (vendor === 'mikrotik' && osFamily === 'routeros') {
        return generateMikroTikRosConfig({
            irDocument: irRes.value,
            authorizedGatePlan,
            capabilityRegistry,
            rejectUnknownFields
        });
    }

    return err(
        createDomainError({
            code: GENERATOR_ERROR_CODES.UNSUPPORTED_VENDOR,
            category: ERROR_CATEGORIES.GENERATION_GATE,
            message: `No existe generador implementado para ${profile.vendor}/${profile.osFamily}.`,
            path: 'sourceMetadata.targetProfile'
        })
    );
}
