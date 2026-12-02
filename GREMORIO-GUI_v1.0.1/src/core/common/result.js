/**
 * Patrón Result<T, DomainError[]> inmutable para flujo determinista sin excepciones ocultas.
 */

/**
 * Construye un resultado exitoso congelado.
 * @template T
 * @param {T} value
 * @returns {{ ok: true, value: T }}
 */
export function ok(value) {
    return Object.freeze({
        ok: true,
        value
    });
}

/**
 * Construye un resultado fallido congelado con lista normalizada de errores.
 * @template E
 * @param {E | E[]} errors
 * @returns {{ ok: false, errors: readonly E[] }}
 */
export function err(errors) {
    const errorList = Array.isArray(errors) ? errors : [errors];
    if (errorList.length === 0) {
        throw new Error('Result.err requiere al menos un error.');
    }
    return Object.freeze({
        ok: false,
        errors: Object.freeze([...errorList])
    });
}

/**
 * Comprueba si un Result es exitoso.
 * @param {{ ok: boolean }} result
 * @returns {boolean}
 */
export function isOk(result) {
    return Boolean(result && result.ok === true);
}

/**
 * Comprueba si un Result es fallido.
 * @param {{ ok: boolean }} result
 * @returns {boolean}
 */
export function isErr(result) {
    return Boolean(result && result.ok === false);
}
