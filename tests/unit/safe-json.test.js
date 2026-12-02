import { describe, it, assert, assertEqual } from '../test-harness.js';
import { OPERATIONAL_LIMITS } from '../../src/core/common/limits.js';
import { ERROR_CODES } from '../../src/core/common/errors.js';
import { parseSafeJson, loadStaticJson } from '../../src/infrastructure/json/safe-json.js';
import { validateIrDocument } from '../../src/core/ir/ir-validator.js';

/**
 * Genera una cadena JSON anidada con exactamente N niveles de profundidad.
 * @param {number} depth
 * @returns {string}
 */
function buildNestedJson(depth) {
    let text = '1';
    for (let i = 1; i < depth; i += 1) {
        text = `{"n":${text}}`;
    }
    return text;
}

describe('Carga segura de JSON y protección contra datos malformados', () => {
    it('parsea JSON válido dentro de los límites permitidos', () => {
        const res = parseSafeJson('{"ok":true,"items":[1,2,3]}');
        assertEqual(res.ok, true);
        assertEqual(res.value.ok, true);
        assertEqual(res.value.items.length, 3);
    });

    it('rechaza JSON malformado sin lanzar excepciones no controladas', () => {
        const res = parseSafeJson('{"broken": [1, 2, }');
        assertEqual(res.ok, false);
        assertEqual(res.errors[0].code, ERROR_CODES.JSON_MALFORMED);
    });

    it('rechaza claves __proto__, constructor y prototype (anti prototype pollution)', () => {
        const protoRes = parseSafeJson('{"__proto__":{"admin":true}}');
        assertEqual(protoRes.ok, false);
        assertEqual(protoRes.errors[0].code, ERROR_CODES.JSON_PROTOTYPE_POLLUTION);

        const ctorRes = parseSafeJson('{"nested":{"constructor":{"x":1}}}');
        assertEqual(ctorRes.ok, false);
        assertEqual(ctorRes.errors[0].code, ERROR_CODES.JSON_PROTOTYPE_POLLUTION);

        const prototypeRes = parseSafeJson('{"prototype":{}}');
        assertEqual(prototypeRes.ok, false);
        assertEqual(prototypeRes.errors[0].code, ERROR_CODES.JSON_PROTOTYPE_POLLUTION);
    });

    it('acepta exactamente 32 niveles de profundidad y rechaza 33 niveles', () => {
        const depth32 = parseSafeJson(buildNestedJson(OPERATIONAL_LIMITS.JSON_MAX_DEPTH));
        assertEqual(depth32.ok, true);

        const depth33 = parseSafeJson(buildNestedJson(OPERATIONAL_LIMITS.JSON_MAX_DEPTH + 1));
        assertEqual(depth33.ok, false);
        assertEqual(depth33.errors[0].code, ERROR_CODES.JSON_DEPTH_EXCEEDED);
    });

    it('carga y valida un fixture JSON IR real mediante fetch nativo', async () => {
        const loaded = await loadStaticJson('./fixtures/valid-ir.json');
        assertEqual(loaded.ok, true);
        const validation = validateIrDocument(loaded.value);
        assert(validation.ok === true, 'El fixture valid-ir.json debe superar validateIrDocument.');
    });

    it('reporta error de JSON malformado al cargar fixture JSON roto vía fetch', async () => {
        const loaded = await loadStaticJson('./fixtures/malformed-ir.json');
        assertEqual(loaded.ok, false);
        assertEqual(loaded.errors[0].code, ERROR_CODES.JSON_MALFORMED);
    });

    it('maneja respuestas HTTP fallidas (404) al cargar JSON estático', async () => {
        const loaded = await loadStaticJson('./fixtures/inexistente-404.json');
        assertEqual(loaded.ok, false);
        assertEqual(loaded.errors[0].code, ERROR_CODES.JSON_FETCH_HTTP_ERROR);
    });

    it('distingue respuestas HTTP no exitosas (404/500) de errores de red o respuesta opaca', async () => {
        const http404Fetch = () => Promise.resolve({ ok: false, status: 404, type: 'basic' });
        const res404 = await loadStaticJson('./fixtures/valid-ir.json', { fetchFn: http404Fetch });
        assertEqual(res404.ok, false);
        assertEqual(res404.errors[0].code, ERROR_CODES.JSON_FETCH_HTTP_ERROR);

        const http500Fetch = () => Promise.resolve({ ok: false, status: 500, type: 'basic' });
        const res500 = await loadStaticJson('./fixtures/valid-ir.json', { fetchFn: http500Fetch });
        assertEqual(res500.ok, false);
        assertEqual(res500.errors[0].code, ERROR_CODES.JSON_FETCH_HTTP_ERROR);

        const opaqueNetFetch = () => Promise.resolve({ ok: false, status: 0, type: 'error' });
        const resNet = await loadStaticJson('./fixtures/valid-ir.json', { fetchFn: opaqueNetFetch });
        assertEqual(resNet.ok, false);
        assertEqual(resNet.errors[0].code, ERROR_CODES.JSON_FETCH_NETWORK_ERROR);
    });

    it('maneja timeout controlado con AbortController en carga JSON', async () => {
        const slowFetch = (_url, { signal }) =>
            new Promise((_resolve, reject) => {
                signal.addEventListener('abort', () => {
                    const abortErr = new Error('Aborted');
                    abortErr.name = 'AbortError';
                    reject(abortErr);
                });
            });

        const loaded = await loadStaticJson('./fixtures/valid-ir.json', {
            timeoutMs: 25,
            fetchFn: slowFetch
        });
        assertEqual(loaded.ok, false);
        assertEqual(loaded.errors[0].code, ERROR_CODES.JSON_FETCH_TIMEOUT);
    });

    it('maneja errores de red en fetch sin excepciones no capturadas', async () => {
        const failingFetch = () => Promise.reject(new TypeError('Failed to fetch'));
        const loaded = await loadStaticJson('./fixtures/valid-ir.json', {
            fetchFn: failingFetch
        });
        assertEqual(loaded.ok, false);
        assertEqual(loaded.errors[0].code, ERROR_CODES.JSON_FETCH_NETWORK_ERROR);
    });

    it('rechaza respuestas fetch por Content-Length o flujo incremental antes de llamar response.text()', async () => {
        let textCalledOnHeader = false;
        let bodyCancelledOnHeader = false;
        const headerTooLargeFetch = () => Promise.resolve({
            ok: true,
            status: 200,
            type: 'basic',
            headers: new Headers({ 'Content-Length': '256' }),
            body: {
                cancel() {
                    bodyCancelledOnHeader = true;
                    return Promise.resolve();
                }
            },
            text() {
                textCalledOnHeader = true;
                return Promise.resolve('{}');
            }
        });

        const headerRes = await loadStaticJson('./fixtures/valid-ir.json', {
            maxBytes: 64,
            fetchFn: headerTooLargeFetch
        });
        assertEqual(headerRes.ok, false);
        assertEqual(headerRes.errors[0].code, ERROR_CODES.SIZE_LIMIT_EXCEEDED);
        assertEqual(textCalledOnHeader, false);
        assertEqual(bodyCancelledOnHeader, true);

        let chunksPulled = 0;
        let textCalledOnStream = false;
        const stream = new ReadableStream({
            pull(controller) {
                chunksPulled += 1;
                if (chunksPulled <= 5) {
                    controller.enqueue(new Uint8Array(30).fill(0x61));
                } else {
                    controller.close();
                }
            }
        }, { highWaterMark: 0 });

        const streamTooLargeFetch = () => Promise.resolve({
            ok: true,
            status: 200,
            type: 'basic',
            headers: new Headers(),
            body: stream,
            text() {
                textCalledOnStream = true;
                return Promise.resolve('{}');
            }
        });

        const streamRes = await loadStaticJson('./fixtures/valid-ir.json', {
            maxBytes: 64,
            fetchFn: streamTooLargeFetch
        });
        assertEqual(streamRes.ok, false);
        assertEqual(streamRes.errors[0].code, ERROR_CODES.SIZE_LIMIT_EXCEEDED);
        assertEqual(textCalledOnStream, false);
        assert(chunksPulled <= 3, 'El stream debe cancelarse antes de leer los 5 chunks.');
    });
});
