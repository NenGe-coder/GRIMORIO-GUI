import { describe, it, assert, assertEqual } from '../test-harness.js';
import {
    SECRET_DETECTION_DISCLAIMER,
    inspectAndRedactText,
    inspectTextSecrets,
    inspectAndRedactJson,
    isSensitiveFieldName
} from '../../src/core/security/secret-redactor.js';
import {
    TRACKED_VALUE_KIND,
    KNOWLEDGE_STATES,
    REDACTION_REASONS,
    REDACTED_MARKER
} from '../../src/core/ir/ir-schema.js';
import { ERROR_CODES } from '../../src/core/common/errors.js';

describe('SecretRedactor: detección y redacción determinista de secretos', () => {
    it('redacta contraseñas explícitas en texto CLI sin alterar comandos no sensibles', () => {
        const cli = [
            'hostname CORE-RTR-01',
            'service password-encryption',
            'enable secret Sup3rS3cret!',
            'username admin privilege 15 secret Adm1nP@ss',
            'snmp-server community PubCommRO RO',
            'ip ssh version 2'
        ].join('\n');

        const res = inspectAndRedactText(cli);
        assertEqual(res.ok, true);
        assertEqual(res.value.hasSecrets, true);
        assertEqual(res.value.secretsRedactedCount, 3);
        assert(res.value.redactedText.includes('hostname CORE-RTR-01'));
        assert(res.value.redactedText.includes('service password-encryption'));
        assert(res.value.redactedText.includes('ip ssh version 2'));
        assert(res.value.redactedText.includes('enable secret [REDACTED]'));
        assert(res.value.redactedText.includes('username admin privilege 15 secret [REDACTED]'));
        assert(res.value.redactedText.includes('snmp-server community [REDACTED] RO'));
        assert(!res.value.redactedText.includes('Sup3rS3cret!'));
        assert(!res.value.redactedText.includes('Adm1nP@ss'));
        assert(!res.value.redactedText.includes('PubCommRO'));
    });

    it('detecta tokens, claves API, Bearer y credenciales en URLs', () => {
        const text = [
            'api_key=my_api_secret_987654',
            'Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9',
            'ghp_1234567890abcdef1234567890abcdef1234',
            'https://deploy:TopSecretUrlPass@repo.example.local/cfg.txt'
        ].join('\n');

        const res = inspectAndRedactText(text);
        assertEqual(res.ok, true);
        assertEqual(res.value.hasSecrets, true);
        assert(!res.value.redactedText.includes('my_api_secret_987654'));
        assert(!res.value.redactedText.includes('eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9'));
        assert(!res.value.redactedText.includes('ghp_1234567890abcdef1234567890abcdef1234'));
        assert(!res.value.redactedText.includes('TopSecretUrlPass'));
        assert(res.value.redactedText.includes('https://deploy:[REDACTED]@repo.example.local/cfg.txt'));
    });

    it('redacta bloques completos de claves privadas PEM multilínea', () => {
        const pem = [
            'hostname GW-01',
            '-----BEGIN RSA PRIVATE KEY-----',
            'MIIEowIBAAKCAQEAv3rExampleBodyLine1',
            'MIIEowIBAAKCAQEAv3rExampleBodyLine2',
            '-----END RSA PRIVATE KEY-----',
            'ip domain-name lab.local'
        ].join('\n');

        const res = inspectAndRedactText(pem);
        assertEqual(res.ok, true);
        assertEqual(res.value.hasSecrets, true);
        assert(!res.value.redactedText.includes('MIIEowIBAAKCAQEAv3rExampleBodyLine1'));
        assert(!res.value.redactedText.includes('BEGIN RSA PRIVATE KEY'));
        assert(res.value.redactedText.includes('hostname GW-01'));
        assert(res.value.redactedText.includes('ip domain-name lab.local'));
    });

    it('soporta variaciones de mayúsculas/minúsculas y evasiones con comillas o espacios', () => {
        const mixed = [
            'ENABLE   SECRET   MixedCasePass1',
            'PaSsWoRd   =   "Quoted Secret 123"',
            'API_KEY :   \'SingleQuotedKey!\'',
            'bearer   tok_Mixed_Bearer_9999'
        ].join('\n');

        const res = inspectAndRedactText(mixed);
        assertEqual(res.ok, true);
        assertEqual(res.value.secretsRedactedCount, 4);
        assert(!res.value.redactedText.includes('MixedCasePass1'));
        assert(!res.value.redactedText.includes('Quoted Secret 123'));
        assert(!res.value.redactedText.includes('SingleQuotedKey!'));
        assert(!res.value.redactedText.includes('tok_Mixed_Bearer_9999'));
    });

    it('evita falsos positivos en configuraciones y descripciones no sensibles', () => {
        const benign = [
            'hostname SW-ACCESS-02',
            'description Link to distribution switch',
            'service password-encryption',
            'aaa new-model',
            'ip ssh authentication-retries 3',
            'logging host 192.0.2.50',
            'ntp server 192.0.2.60'
        ].join('\n');

        const res = inspectAndRedactText(benign);
        assertEqual(res.ok, true);
        assertEqual(res.value.hasSecrets, false);
        assertEqual(res.value.secretsRedactedCount, 0);
        assertEqual(res.value.redactedText, benign);
    });

    it('redacta secretos en estructuras JSON anidadas y normaliza TrackedValue sensible', () => {
        const json = {
            nested: {
                auth: {
                    apiKey: 'secret-api-999',
                    note: 'Authorization: Bearer token_nested_12345'
                },
                enableSecret: {
                    kind: TRACKED_VALUE_KIND,
                    knowledgeState: KNOWLEDGE_STATES.PRESENT,
                    value: 'ExposedEnableSecret',
                    redaction: { isRedacted: false, reason: null },
                    nonSensitiveMetadata: { declaredType: 'secret' },
                    provenance: {
                        sourceType: 'cli-line',
                        sourceRef: 'L3',
                        redactedSnippet: 'enable secret ExposedEnableSecret'
                    }
                }
            }
        };

        const res = inspectAndRedactJson(json);
        assertEqual(res.ok, true);
        assertEqual(res.value.hasSecrets, true);
        const sanitized = res.value.sanitizedValue;
        assertEqual(sanitized.nested.auth.apiKey, REDACTED_MARKER);
        assert(!sanitized.nested.auth.note.includes('token_nested_12345'));
        assertEqual(sanitized.nested.enableSecret.knowledgeState, KNOWLEDGE_STATES.PRESENT);
        assertEqual(sanitized.nested.enableSecret.value, null);
        assertEqual(sanitized.nested.enableSecret.redaction.isRedacted, true);
        assertEqual(sanitized.nested.enableSecret.redaction.reason, REDACTION_REASONS.SECRET_DETECTED);
        assert(!sanitized.nested.enableSecret.provenance.redactedSnippet.includes('ExposedEnableSecret'));
    });

    it('no revela el secreto original en inspectTextSecrets ni en errores ante entradas malformadas', () => {
        const inspectOnly = inspectTextSecrets('enable secret UltraSecretNoLeak');
        assertEqual(inspectOnly.ok, true);
        assertEqual(inspectOnly.value.hasSecrets, true);
        assert(!JSON.stringify(inspectOnly.value).includes('UltraSecretNoLeak'));
        assert(inspectOnly.value.bestEffortDisclaimer === SECRET_DETECTION_DISCLAIMER);

        const badText = inspectAndRedactText(null);
        assertEqual(badText.ok, false);
        assertEqual(badText.errors[0].code, ERROR_CODES.INVALID_TYPE);

        const badJson = inspectAndRedactJson(undefined);
        assertEqual(badJson.ok, false);
    });

    it('redacta secretos entrecomillados con espacios en SNMP/claves compartidas y tokens Bearer cortos', () => {
        const cli = [
            'snmp-server community "My Secret Community" RO',
            'tacacs-server key \'Shared Key With Spaces\'',
            'Authorization: Bearer ab12',
            'hostname EDGE-01'
        ].join('\n');

        const res = inspectAndRedactText(cli);
        assertEqual(res.ok, true);
        assertEqual(res.value.secretsRedactedCount, 3);
        assert(!res.value.redactedText.includes('My Secret Community'));
        assert(!res.value.redactedText.includes('Shared Key With Spaces'));
        assert(!res.value.redactedText.includes('ab12'));
        assert(res.value.redactedText.includes('snmp-server community [REDACTED] RO'));
        assert(res.value.redactedText.includes('hostname EDGE-01'));
        assertEqual(isSensitiveFieldName('api_key'), true);
        assertEqual(isSensitiveFieldName('hostname'), false);
    });

    it('normaliza TrackedValue bajo claves genéricas con secretos inline o isRedacted inconsistente', () => {
        const json = {
            sections: {
                customDomain: {
                    customCred: {
                        kind: TRACKED_VALUE_KIND,
                        knowledgeState: KNOWLEDGE_STATES.PRESENT,
                        value: 'Authorization: Bearer secret_inline_999',
                        redaction: { isRedacted: false, reason: null },
                        nonSensitiveMetadata: null,
                        provenance: {
                            sourceType: 'cli-line',
                            sourceRef: 'L1',
                            redactedSnippet: 'Bearer secret_inline_999'
                        }
                    },
                    brokenRedacted: {
                        kind: TRACKED_VALUE_KIND,
                        knowledgeState: KNOWLEDGE_STATES.PRESENT,
                        value: 'ResidualPlainSecret',
                        redaction: { isRedacted: true, reason: REDACTION_REASONS.SECRET_DETECTED },
                        nonSensitiveMetadata: null,
                        provenance: {
                            sourceType: 'cli-line',
                            sourceRef: 'L2',
                            redactedSnippet: '[REDACTED]'
                        }
                    }
                }
            }
        };

        const res = inspectAndRedactJson(json);
        assertEqual(res.ok, true);
        const cred = res.value.sanitizedValue.sections.customDomain.customCred;
        assertEqual(cred.knowledgeState, KNOWLEDGE_STATES.PRESENT);
        assertEqual(cred.value, null);
        assertEqual(cred.redaction.isRedacted, true);
        assertEqual(cred.redaction.reason, REDACTION_REASONS.SECRET_DETECTED);
        assert(!cred.provenance.redactedSnippet.includes('secret_inline_999'));

        const broken = res.value.sanitizedValue.sections.customDomain.brokenRedacted;
        assertEqual(broken.value, null);
        assertEqual(broken.redaction.isRedacted, true);
    });

    it('rechaza claves __proto__, constructor y prototype directamente en inspectAndRedactJson', () => {
        const maliciousObj = JSON.parse('{"__proto__":{"polluted":true}}');
        const protoRes = inspectAndRedactJson(maliciousObj);
        assertEqual(protoRes.ok, false);
        assertEqual(protoRes.errors[0].code, ERROR_CODES.JSON_PROTOTYPE_POLLUTION);

        const ctorRes = inspectAndRedactJson({ nested: { constructor: { bad: 1 } } });
        assertEqual(ctorRes.ok, false);
        assertEqual(ctorRes.errors[0].code, ERROR_CODES.JSON_PROTOTYPE_POLLUTION);
    });

    it('redacta enable algorithm-type, snmp-server user v3 y radius/tacacs host key sin falsos positivos ni doble conteo', () => {
        const ciscoCli = [
            'enable algorithm-type scrypt secret ScryptEnablePass1',
            'enable algorithm-type sha256 secret 8 HashEnablePass2',
            'snmp-server user netops ops-grp v3 auth sha AuthV3Secret priv aes 128 PrivV3Secret access 99',
            'snmp-server user readonly-v1 ops-grp v1',
            'radius-server host 192.0.2.10 auth-port 1812 acct-port 1813 key RadHostSecret99',
            'radius-server host 192.0.2.11 auth-port 1812',
            'tacacs-server host 192.0.2.20 single-connection key TacHostSecret88'
        ].join('\n');

        const res = inspectAndRedactText(ciscoCli);
        assertEqual(res.ok, true);
        assertEqual(res.value.secretsRedactedCount, 6);
        assert(!res.value.redactedText.includes('ScryptEnablePass1'));
        assert(!res.value.redactedText.includes('HashEnablePass2'));
        assert(!res.value.redactedText.includes('AuthV3Secret'));
        assert(!res.value.redactedText.includes('PrivV3Secret'));
        assert(!res.value.redactedText.includes('RadHostSecret99'));
        assert(!res.value.redactedText.includes('TacHostSecret88'));
        assert(res.value.redactedText.includes('snmp-server user readonly-v1 ops-grp v1'));
        assert(res.value.redactedText.includes('radius-server host 192.0.2.11 auth-port 1812'));

        const singleTrackedRes = inspectAndRedactJson({
            enableSecret: {
                kind: TRACKED_VALUE_KIND,
                knowledgeState: KNOWLEDGE_STATES.PRESENT,
                value: 'PlainTrackedSecret',
                redaction: { isRedacted: false, reason: null },
                nonSensitiveMetadata: null,
                provenance: {
                    sourceType: 'cli-line',
                    sourceRef: 'L1',
                    redactedSnippet: 'enable secret PlainTrackedSecret'
                }
            }
        });
        assertEqual(singleTrackedRes.ok, true);
        assertEqual(singleTrackedRes.value.secretsRedactedCount, 1);
    });
});
