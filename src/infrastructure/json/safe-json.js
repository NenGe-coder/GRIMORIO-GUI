import { OPERATIONAL_LIMITS } from '../../core/common/limits.js';
import { ERROR_CATEGORIES, ERROR_CODES, createDomainError } from '../../core/common/errors.js';
import { ok, err, isErr } from '../../core/common/result.js';
import { validateRawJsonText, validateScalarString } from '../../core/validators/input-validators.js';

const FORBIDDEN_JSON_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

/**
 * Inspecciona iterativamente un árbol JSON parseado para validar profundidad máxima
 * y ausencia de claves asociadas a prototype pollution.
 * @param {unknown} root
 * @param {number} maxDepth
 * @param {string} basePath
 * @returns {object | null}
 */
function inspectParsedTree(root, maxDepth, basePath) {
    const stack = [{ node: root, depth: 1, path: basePath }];

    while (stack.length > 0) {
        const current = stack.pop();
        const { node, depth, path } = current;

        if (depth > maxDepth) {
            return createDomainError({
                code: ERROR_CODES.JSON_DEPTH_EXCEEDED,
                category: ERROR_CATEGORIES.JSON_SECURITY,
                message: `El JSON supera la profundidad máxima provisional de ${maxDepth} niveles.`,
                path,
                details: { depth, maxDepth }
            });
        }

        if (node === null || typeof node !== 'object') {
            continue;
        }

        if (Array.isArray(node)) {
            for (let i = node.length - 1; i >= 0; i -= 1) {
                stack.push({
                    node: node[i],
                    depth: depth + 1,
                    path: `${path}[${i}]`
                });
            }
            continue;
        }

        const keys = Object.getOwnPropertyNames(node);
        for (let i = keys.length - 1; i >= 0; i -= 1) {
            const key = keys[i];
            if (FORBIDDEN_JSON_KEYS.has(key)) {
                return createDomainError({
                    code: ERROR_CODES.JSON_PROTOTYPE_POLLUTION,
                    category: ERROR_CATEGORIES.JSON_SECURITY,
                    message: `Clave JSON prohibida por seguridad: "${key}".`,
                    path: `${path}.${key}`,
                    details: { forbiddenKey: key }
                });
            }
            stack.push({
                node: node[key],
                depth: depth + 1,
                path: `${path}.${key}`
            });
        }
    }

    return null;
}

/**
 * Parsea texto JSON de forma segura aplicando límites de tamaño, profundidad
 * y rechazo explícito de claves de prototype pollution.
 * @param {unknown} rawText
 * @param {object} [options]
 * @param {number} [options.maxBytes]
 * @param {number} [options.maxDepth]
 * @param {string} [options.path]
 * @returns {{ ok: true, value: unknown } | { ok: false, errors: readonly object[] }}
 */
export function parseSafeJson(
    rawText,
    {
        maxBytes = OPERATIONAL_LIMITS.JSON_IR_MAX_BYTES,
        maxDepth = OPERATIONAL_LIMITS.JSON_MAX_DEPTH,
        path = 'json'
    } = {}
) {
    const rawCheck = validateRawJsonText(rawText, { maxBytes, path });
    if (isErr(rawCheck)) {
        return rawCheck;
    }

    let forbiddenKeyDetected = null;
    let parsed;

    try {
        parsed = JSON.parse(rawText, (key, value) => {
            if (FORBIDDEN_JSON_KEYS.has(key) && !forbiddenKeyDetected) {
                forbiddenKeyDetected = key;
            }
            return value;
        });
    } catch {
        return err(
            createDomainError({
                code: ERROR_CODES.JSON_MALFORMED,
                category: ERROR_CATEGORIES.JSON_LOAD,
                message: 'El documento JSON está malformado y no puede parsearse.',
                path
            })
        );
    }

    if (forbiddenKeyDetected) {
        return err(
            createDomainError({
                code: ERROR_CODES.JSON_PROTOTYPE_POLLUTION,
                category: ERROR_CATEGORIES.JSON_SECURITY,
                message: `Clave JSON prohibida por seguridad: "${forbiddenKeyDetected}".`,
                path,
                details: { forbiddenKey: forbiddenKeyDetected }
            })
        );
    }

    const treeError = inspectParsedTree(parsed, maxDepth, path);
    if (treeError) {
        return err(treeError);
    }

    return ok(parsed);
}

/**
 * Lee el cuerpo de una respuesta HTTP verificando límites de tamaño antes de materializar
 * cadenas completas en memoria (Content-Length y lectura incremental por chunks).
 * @param {Response} response
 * @param {number} maxBytes
 * @param {string} url
 * @returns {Promise<{ ok: true, value: string } | { ok: false, errors: readonly object[] }>}
 */
async function readResponseTextWithinLimit(response, maxBytes, url) {
    if (response.headers && typeof response.headers.get === 'function') {
        const contentLengthRaw = response.headers.get('content-length');
        if (typeof contentLengthRaw === 'string' && /^\d+$/.test(contentLengthRaw.trim())) {
            const declaredBytes = Number.parseInt(contentLengthRaw.trim(), 10);
            if (Number.isFinite(declaredBytes) && declaredBytes > maxBytes) {
                if (response.body && typeof response.body.cancel === 'function') {
                    try {
                        await response.body.cancel();
                    } catch {
                        // Ignorar fallo al cancelar flujo descartado por límite.
                    }
                }
                return err(
                    createDomainError({
                        code: ERROR_CODES.SIZE_LIMIT_EXCEEDED,
                        category: ERROR_CATEGORIES.INPUT_LIMIT,
                        message: `El recurso JSON declarado (${declaredBytes} bytes) excede el límite provisional de ${maxBytes} bytes.`,
                        path: url,
                        details: { byteLength: declaredBytes, maxBytes }
                    })
                );
            }
        }
    }

    if (response.body && typeof response.body.getReader === 'function') {
        const reader = response.body.getReader();
        const chunks = [];
        let totalBytes = 0;

        try {
            while (true) {
                const { done, value } = await reader.read();
                if (done) {
                    break;
                }
                const chunk = value instanceof Uint8Array ? value : new Uint8Array(value);
                totalBytes += chunk.byteLength;
                if (totalBytes > maxBytes) {
                    try {
                        await reader.cancel();
                    } catch {
                        // Ignorar fallo al cancelar reader tras superar límite.
                    }
                    return err(
                        createDomainError({
                            code: ERROR_CODES.SIZE_LIMIT_EXCEEDED,
                            category: ERROR_CATEGORIES.INPUT_LIMIT,
                            message: `El flujo JSON excede el límite provisional de ${maxBytes} bytes.`,
                            path: url,
                            details: { byteLength: totalBytes, maxBytes }
                        })
                    );
                }
                chunks.push(chunk);
            }
        } finally {
            try {
                reader.releaseLock();
            } catch {
                // El lock puede haberse liberado tras cancel o abort.
            }
        }

        const merged = new Uint8Array(totalBytes);
        let offset = 0;
        for (const chunk of chunks) {
            merged.set(chunk, offset);
            offset += chunk.byteLength;
        }
        return ok(new TextDecoder('utf-8').decode(merged));
    }

    if (typeof response.text === 'function') {
        const rawText = await response.text();
        return ok(rawText);
    }

    return err(
        createDomainError({
            code: ERROR_CODES.JSON_FETCH_NETWORK_ERROR,
            category: ERROR_CATEGORIES.JSON_LOAD,
            message: 'La respuesta HTTP no expone un cuerpo legible para cargar el JSON.',
            path: url
        })
    );
}

/**
 * Carga un archivo JSON estático mediante fetch nativo con timeout controlado y validación segura.
 * @param {string} url
 * @param {object} [options]
 * @param {number} [options.timeoutMs]
 * @param {number} [options.maxBytes]
 * @param {number} [options.maxDepth]
 * @param {typeof fetch} [options.fetchFn]
 * @returns {Promise<{ ok: true, value: unknown } | { ok: false, errors: readonly object[] }>}
 */
export async function loadStaticJson(
    url,
    {
        timeoutMs = OPERATIONAL_LIMITS.JSON_FETCH_TIMEOUT_MS,
        maxBytes = OPERATIONAL_LIMITS.JSON_IR_MAX_BYTES,
        maxDepth = OPERATIONAL_LIMITS.JSON_MAX_DEPTH,
        fetchFn = globalThis.fetch
    } = {}
) {
    const urlCheck = validateScalarString(url, { path: 'jsonUrl' });
    if (isErr(urlCheck)) {
        return urlCheck;
    }

    if (typeof fetchFn !== 'function') {
        return err(
            createDomainError({
                code: ERROR_CODES.JSON_FETCH_NETWORK_ERROR,
                category: ERROR_CATEGORIES.JSON_LOAD,
                message: 'La API fetch no está disponible en este entorno.',
                path: url
            })
        );
    }

    const controller = new AbortController();
    const timerId = globalThis.setTimeout(() => {
        controller.abort();
    }, timeoutMs);

    try {
        const requestInit = {
            method: 'GET',
            headers: { Accept: 'application/json' },
            signal: controller.signal
        };
        const response = fetchFn === globalThis.fetch
            ? await globalThis.fetch(url, requestInit)
            : await fetchFn(url, requestInit);

        if (!response || response.type === 'error' || response.status === 0) {
            return err(
                createDomainError({
                    code: ERROR_CODES.JSON_FETCH_NETWORK_ERROR,
                    category: ERROR_CATEGORIES.JSON_LOAD,
                    message: 'No se pudo completar la petición de red para cargar el JSON estático.',
                    path: url
                })
            );
        }

        if (!response.ok) {
            return err(
                createDomainError({
                    code: ERROR_CODES.JSON_FETCH_HTTP_ERROR,
                    category: ERROR_CATEGORIES.JSON_LOAD,
                    message: `Error HTTP al cargar recurso JSON (${response.status}).`,
                    path: url,
                    details: { status: response.status }
                })
            );
        }

        const rawTextRes = await readResponseTextWithinLimit(response, maxBytes, url);
        if (isErr(rawTextRes)) {
            return rawTextRes;
        }
        return parseSafeJson(rawTextRes.value, { maxBytes, maxDepth, path: url });
    } catch (caught) {
        if (caught && caught.name === 'AbortError') {
            return err(
                createDomainError({
                    code: ERROR_CODES.JSON_FETCH_TIMEOUT,
                    category: ERROR_CATEGORIES.JSON_LOAD,
                    message: `Tiempo de espera agotado (${timeoutMs} ms) al cargar JSON estático.`,
                    path: url,
                    details: { timeoutMs }
                })
            );
        }

        return err(
            createDomainError({
                code: ERROR_CODES.JSON_FETCH_NETWORK_ERROR,
                category: ERROR_CATEGORIES.JSON_LOAD,
                message: 'No se pudo cargar el recurso JSON estático (verifique servidor HTTP estático y ruta).',
                path: url
            })
        );
    } finally {
        globalThis.clearTimeout(timerId);
    }
}
