import { describe, it, assert, assertEqual } from '../test-harness.js';
import { OPERATIONAL_LIMITS, PROVISIONAL_LIMITS_META } from '../../src/core/common/limits.js';
import { ERROR_CODES } from '../../src/core/common/errors.js';
import {
    validateCliTextInput,
    validateScalarString,
    validateRawJsonText
} from '../../src/core/validators/input-validators.js';

describe('Límites operativos provisionales y validación de entradas', () => {
    it('expone exactamente los límites provisionales aprobados en Fase 1 sin marcarlos como validados', () => {
        assertEqual(OPERATIONAL_LIMITS.CLI_MAX_BYTES, 1048576);
        assertEqual(OPERATIONAL_LIMITS.CLI_MAX_LINES, 20000);
        assertEqual(OPERATIONAL_LIMITS.CLI_MAX_LINE_LENGTH, 4096);
        assertEqual(OPERATIONAL_LIMITS.JSON_IR_MAX_BYTES, 2097152);
        assertEqual(OPERATIONAL_LIMITS.JSON_MAX_DEPTH, 32);
        assertEqual(OPERATIONAL_LIMITS.JSON_FETCH_TIMEOUT_MS, 5000);
        assertEqual(OPERATIONAL_LIMITS.OBJECT_URL_REVOKE_DELAY_MS, 30000);
        assertEqual(PROVISIONAL_LIMITS_META.status, 'provisional');
        assertEqual(PROVISIONAL_LIMITS_META.validatedByTests, false);
    });

    it('acepta texto CLI multilínea válido y normaliza saltos CRLF a LF', () => {
        const res = validateCliTextInput('hostname R1\r\ninterface Gi0/1\n description uplink');
        assert(res.ok === true, 'Debe aceptar entrada multilínea válida.');
        assertEqual(res.value.lineCount, 3);
        assertEqual(res.value.normalizedText, 'hostname R1\ninterface Gi0/1\n description uplink');
    });

    it('rechaza texto CLI cuando no es string o está vacío', () => {
        const notStr = validateCliTextInput(12345);
        assertEqual(notStr.ok, false);
        assertEqual(notStr.errors[0].code, ERROR_CODES.INVALID_TYPE);

        const empty = validateCliTextInput('   \r\n  ');
        assertEqual(empty.ok, false);
        assertEqual(empty.errors[0].code, ERROR_CODES.EMPTY_REQUIRED_VALUE);
    });

    it('rechaza texto CLI que excede 1 MiB (1.048.576 bytes)', () => {
        const oversized = 'a'.repeat(OPERATIONAL_LIMITS.CLI_MAX_BYTES + 1);
        const res = validateCliTextInput(oversized);
        assertEqual(res.ok, false);
        assertEqual(res.errors[0].code, ERROR_CODES.SIZE_LIMIT_EXCEEDED);
    });

    it('rechaza texto CLI que excede 20.000 líneas', () => {
        const tooManyLines = new Array(OPERATIONAL_LIMITS.CLI_MAX_LINES + 1).fill('!').join('\n');
        const res = validateCliTextInput(tooManyLines);
        assertEqual(res.ok, false);
        assertEqual(res.errors[0].code, ERROR_CODES.LINE_COUNT_EXCEEDED);
    });

    it('rechaza línea individual que supera 4.096 caracteres', () => {
        const longLine = `hostname ${'x'.repeat(OPERATIONAL_LIMITS.CLI_MAX_LINE_LENGTH)}`;
        const res = validateCliTextInput(longLine);
        assertEqual(res.ok, false);
        assertEqual(res.errors[0].code, ERROR_CODES.LINE_LENGTH_EXCEEDED);
    });

    it('rechaza caracteres de control binarios en entrada CLI (NUL o ESC)', () => {
        const withNul = validateCliTextInput('hostname R1\x00');
        assertEqual(withNul.ok, false);
        assertEqual(withNul.errors[0].code, ERROR_CODES.FORBIDDEN_CONTROL_CHAR);

        const withEsc = validateCliTextInput('hostname \x1b[31mR1');
        assertEqual(withEsc.ok, false);
        assertEqual(withEsc.errors[0].code, ERROR_CODES.FORBIDDEN_CONTROL_CHAR);
    });

    it('rechaza CR/LF y caracteres de control dentro de valores escalares del IR', () => {
        const valid = validateScalarString('Router-Core-01', { path: 'hostname' });
        assertEqual(valid.ok, true);

        const withLf = validateScalarString('R1\nip http server', { path: 'hostname' });
        assertEqual(withLf.ok, false);
        assertEqual(withLf.errors[0].code, ERROR_CODES.FORBIDDEN_CRLF_IN_SCALAR);

        const withCr = validateScalarString('R1\rreload', { path: 'hostname' });
        assertEqual(withCr.ok, false);
        assertEqual(withCr.errors[0].code, ERROR_CODES.FORBIDDEN_CRLF_IN_SCALAR);

        const withTab = validateScalarString('R1\tbad', { path: 'hostname' });
        assertEqual(withTab.ok, false);
        assertEqual(withTab.errors[0].code, ERROR_CODES.FORBIDDEN_CONTROL_CHAR);
    });

    it('rechaza JSON crudo que supera 2 MiB (2.097.152 bytes)', () => {
        const oversizedJson = `"${'b'.repeat(OPERATIONAL_LIMITS.JSON_IR_MAX_BYTES + 1)}"`;
        const res = validateRawJsonText(oversizedJson);
        assertEqual(res.ok, false);
        assertEqual(res.errors[0].code, ERROR_CODES.SIZE_LIMIT_EXCEEDED);
    });
});
