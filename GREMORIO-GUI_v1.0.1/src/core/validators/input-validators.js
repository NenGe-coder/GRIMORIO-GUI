import { OPERATIONAL_LIMITS } from '../common/limits.js';
import { ERROR_CATEGORIES, ERROR_CODES, createDomainError } from '../common/errors.js';
import { ok, err } from '../common/result.js';

const utf8Encoder = new TextEncoder();

/**
 * Calcula la longitud exacta en bytes UTF-8 de una cadena.
 * @param {string} text
 * @returns {number}
 */
export function getUtf8ByteLength(text) {
    return utf8Encoder.encode(text).length;
}

/**
 * Busca el primer carácter de control prohibido en una cadena.
 * @param {string} text
 * @param {boolean} allowNewlinesAndTabs
 * @returns {{ index: number, codePoint: number, isCrLf: boolean } | null}
 */
export function findForbiddenControlChar(text, allowNewlinesAndTabs) {
    for (let i = 0; i < text.length; i += 1) {
        const code = text.charCodeAt(i);
        const isCr = code === 0x0d;
        const isLf = code === 0x0a;
        const isTab = code === 0x09;

        if (allowNewlinesAndTabs && (isCr || isLf || isTab)) {
            continue;
        }
        if (code < 0x20 || code === 0x7f) {
            return {
                index: i,
                codePoint: code,
                isCrLf: isCr || isLf
            };
        }
    }
    return null;
}

/**
 * Valida una cadena escalar del IR (sin CR/LF ni caracteres de control).
 * @param {unknown} value
 * @param {object} [options]
 * @param {string | null} [options.path]
 * @param {boolean} [options.allowEmpty]
 * @param {number} [options.maxLength]
 * @returns {{ ok: true, value: string } | { ok: false, errors: readonly object[] }}
 */
export function validateScalarString(
    value,
    {
        path = null,
        allowEmpty = false,
        maxLength = OPERATIONAL_LIMITS.CLI_MAX_LINE_LENGTH
    } = {}
) {
    if (typeof value !== 'string') {
        return err(
            createDomainError({
                code: ERROR_CODES.INVALID_TYPE,
                category: ERROR_CATEGORIES.INPUT_FORMAT,
                message: 'Se esperaba una cadena de texto escalar.',
                path,
                details: { expected: 'string', received: value === null ? 'null' : typeof value }
            })
        );
    }

    const controlHit = findForbiddenControlChar(value, false);
    if (controlHit) {
        return err(
            createDomainError({
                code: controlHit.isCrLf
                    ? ERROR_CODES.FORBIDDEN_CRLF_IN_SCALAR
                    : ERROR_CODES.FORBIDDEN_CONTROL_CHAR,
                category: ERROR_CATEGORIES.INPUT_FORMAT,
                message: controlHit.isCrLf
                    ? 'Valor escalar rechazado: no se permiten saltos de línea CR/LF.'
                    : 'Valor escalar rechazado: contiene caracteres de control no permitidos.',
                path,
                details: { index: controlHit.index, codePoint: controlHit.codePoint }
            })
        );
    }

    if (!allowEmpty && value.trim().length === 0) {
        return err(
            createDomainError({
                code: ERROR_CODES.EMPTY_REQUIRED_VALUE,
                category: ERROR_CATEGORIES.INPUT_FORMAT,
                message: 'El valor escalar obligatorio no puede estar vacío.',
                path
            })
        );
    }

    if (value.length > maxLength) {
        return err(
            createDomainError({
                code: ERROR_CODES.LINE_LENGTH_EXCEEDED,
                category: ERROR_CATEGORIES.INPUT_LIMIT,
                message: `El valor escalar excede el máximo permitido de ${maxLength} caracteres.`,
                path,
                details: { length: value.length, maxLength }
            })
        );
    }

    return ok(value);
}

/**
 * Valida una entrada textual multilínea (CLI / fragmento) contra los límites provisionales.
 * Permite saltos de línea normales y tabulaciones; rechaza otros caracteres de control.
 * @param {unknown} rawText
 * @param {object} [options]
 * @param {number} [options.maxBytes]
 * @param {number} [options.maxLines]
 * @param {number} [options.maxLineLength]
 * @param {string} [options.path]
 * @returns {{ ok: true, value: { normalizedText: string, byteLength: number, lineCount: number, maxObservedLineLength: number } } | { ok: false, errors: readonly object[] }}
 */
export function validateCliTextInput(
    rawText,
    {
        maxBytes = OPERATIONAL_LIMITS.CLI_MAX_BYTES,
        maxLines = OPERATIONAL_LIMITS.CLI_MAX_LINES,
        maxLineLength = OPERATIONAL_LIMITS.CLI_MAX_LINE_LENGTH,
        path = 'cliInput'
    } = {}
) {
    if (typeof rawText !== 'string') {
        return err(
            createDomainError({
                code: ERROR_CODES.INVALID_TYPE,
                category: ERROR_CATEGORIES.INPUT_FORMAT,
                message: 'La entrada CLI debe ser una cadena de texto.',
                path,
                details: { expected: 'string', received: rawText === null ? 'null' : typeof rawText }
            })
        );
    }

    if (rawText.trim().length === 0) {
        return err(
            createDomainError({
                code: ERROR_CODES.EMPTY_REQUIRED_VALUE,
                category: ERROR_CATEGORIES.INPUT_FORMAT,
                message: 'La entrada CLI está vacía.',
                path
            })
        );
    }

    const byteLength = getUtf8ByteLength(rawText);
    if (byteLength > maxBytes) {
        return err(
            createDomainError({
                code: ERROR_CODES.SIZE_LIMIT_EXCEEDED,
                category: ERROR_CATEGORIES.INPUT_LIMIT,
                message: `La entrada CLI excede el límite provisional de ${maxBytes} bytes.`,
                path,
                details: { byteLength, maxBytes }
            })
        );
    }

    const controlHit = findForbiddenControlChar(rawText, true);
    if (controlHit) {
        return err(
            createDomainError({
                code: ERROR_CODES.FORBIDDEN_CONTROL_CHAR,
                category: ERROR_CATEGORIES.INPUT_FORMAT,
                message: 'La entrada CLI contiene caracteres de control binarios no permitidos.',
                path,
                details: { index: controlHit.index, codePoint: controlHit.codePoint }
            })
        );
    }

    const normalizedText = rawText.replace(/\r\n/g, '\n').replace(/\r/g, '\n');
    const lines = normalizedText.split('\n');
    if (lines.length > maxLines) {
        return err(
            createDomainError({
                code: ERROR_CODES.LINE_COUNT_EXCEEDED,
                category: ERROR_CATEGORIES.INPUT_LIMIT,
                message: `La entrada CLI supera el límite provisional de ${maxLines} líneas.`,
                path,
                details: { lineCount: lines.length, maxLines }
            })
        );
    }

    const lineErrors = [];
    let maxObservedLineLength = 0;

    for (let i = 0; i < lines.length; i += 1) {
        const len = lines[i].length;
        if (len > maxObservedLineLength) {
            maxObservedLineLength = len;
        }
        if (len > maxLineLength) {
            lineErrors.push(
                createDomainError({
                    code: ERROR_CODES.LINE_LENGTH_EXCEEDED,
                    category: ERROR_CATEGORIES.INPUT_LIMIT,
                    message: `La línea ${i + 1} supera el límite provisional de ${maxLineLength} caracteres.`,
                    path: `${path}.line[${i + 1}]`,
                    details: { lineNumber: i + 1, length: len, maxLineLength }
                })
            );
            if (lineErrors.length >= 20) {
                break;
            }
        }
    }

    if (lineErrors.length > 0) {
        return err(lineErrors);
    }

    return ok(
        Object.freeze({
            normalizedText,
            byteLength,
            lineCount: lines.length,
            maxObservedLineLength
        })
    );
}

/**
 * Valida texto JSON crudo antes de parsearlo (tipo, no vacío, tamaño y control chars).
 * @param {unknown} rawJsonText
 * @param {object} [options]
 * @param {number} [options.maxBytes]
 * @param {string} [options.path]
 * @returns {{ ok: true, value: { byteLength: number } } | { ok: false, errors: readonly object[] }}
 */
export function validateRawJsonText(
    rawJsonText,
    {
        maxBytes = OPERATIONAL_LIMITS.JSON_IR_MAX_BYTES,
        path = 'jsonInput'
    } = {}
) {
    if (typeof rawJsonText !== 'string') {
        return err(
            createDomainError({
                code: ERROR_CODES.INVALID_TYPE,
                category: ERROR_CATEGORIES.INPUT_FORMAT,
                message: 'El contenido JSON debe ser una cadena de texto.',
                path,
                details: { expected: 'string', received: rawJsonText === null ? 'null' : typeof rawJsonText }
            })
        );
    }

    if (rawJsonText.trim().length === 0) {
        return err(
            createDomainError({
                code: ERROR_CODES.EMPTY_REQUIRED_VALUE,
                category: ERROR_CATEGORIES.INPUT_FORMAT,
                message: 'El documento JSON está vacío.',
                path
            })
        );
    }

    const byteLength = getUtf8ByteLength(rawJsonText);
    if (byteLength > maxBytes) {
        return err(
            createDomainError({
                code: ERROR_CODES.SIZE_LIMIT_EXCEEDED,
                category: ERROR_CATEGORIES.INPUT_LIMIT,
                message: `El JSON excede el límite provisional de ${maxBytes} bytes.`,
                path,
                details: { byteLength, maxBytes }
            })
        );
    }

    const controlHit = findForbiddenControlChar(rawJsonText, true);
    if (controlHit) {
        return err(
            createDomainError({
                code: ERROR_CODES.FORBIDDEN_CONTROL_CHAR,
                category: ERROR_CATEGORIES.INPUT_FORMAT,
                message: 'El texto JSON contiene caracteres de control binarios no permitidos.',
                path,
                details: { index: controlHit.index, codePoint: controlHit.codePoint }
            })
        );
    }

    return ok(Object.freeze({ byteLength }));
}
