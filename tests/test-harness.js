/**
 * Motor mínimo de pruebas y aserciones en JavaScript puro (ES Modules)
 * ejecutable directamente en navegador sin dependencias externas.
 * Utiliza exclusivamente createElement y textContent (cero innerHTML).
 */

const registeredSuites = [];
let activeSuite = null;

/**
 * Registra una suite de pruebas.
 * @param {string} name
 * @param {() => void} defineFn
 */
export function describe(name, defineFn) {
    const suite = { name, tests: [] };
    registeredSuites.push(suite);
    const prevSuite = activeSuite;
    activeSuite = suite;
    try {
        defineFn();
    } finally {
        activeSuite = prevSuite;
    }
}

/**
 * Registra un caso de prueba síncrono o asíncrono dentro de la suite activa.
 * @param {string} name
 * @param {() => (void | Promise<void>)} testFn
 */
export function it(name, testFn) {
    if (!activeSuite) {
        throw new Error('it() debe llamarse dentro de describe().');
    }
    activeSuite.tests.push({ name, testFn });
}

/**
 * Aserción booleana estricta.
 * @param {boolean} condition
 * @param {string} [message]
 */
export function assert(condition, message = 'Aserción fallida.') {
    if (condition !== true) {
        throw new Error(message);
    }
}

/**
 * Aserción de igualdad estricta (Object.is).
 * @param {unknown} actual
 * @param {unknown} expected
 * @param {string} [message]
 */
export function assertEqual(actual, expected, message = '') {
    if (!Object.is(actual, expected)) {
        const prefix = message ? `${message} — ` : '';
        throw new Error(`${prefix}Esperado: ${String(expected)}, Recibido: ${String(actual)}`);
    }
}

/**
 * Verifica que una función síncrona lance una excepción.
 * @param {() => void} fn
 * @param {string} [message]
 */
export function assertThrows(fn, message = 'Se esperaba que la función lanzara un error.') {
    let didThrow = false;
    try {
        fn();
    } catch {
        didThrow = true;
    }
    if (!didThrow) {
        throw new Error(message);
    }
}

/**
 * Ejecuta todas las suites registradas de forma determinista.
 * @returns {Promise<{ executed: number, passed: number, failed: number, pending: number, suites: object[] }>}
 */
export async function runAllSuites() {
    let executed = 0;
    let passed = 0;
    let failed = 0;
    const pending = 0;
    const suiteResults = [];

    for (const suite of registeredSuites) {
        const cases = [];
        for (const testCase of suite.tests) {
            executed += 1;
            try {
                await testCase.testFn();
                passed += 1;
                cases.push({ name: testCase.name, passed: true, error: null });
            } catch (error) {
                failed += 1;
                cases.push({
                    name: testCase.name,
                    passed: false,
                    error: error instanceof Error ? error.message : String(error)
                });
            }
        }
        suiteResults.push({ name: suite.name, cases });
    }

    return {
        executed,
        passed,
        failed,
        pending,
        suites: suiteResults
    };
}

/**
 * Renderiza el reporte de pruebas en el DOM usando exclusivamente APIs seguras (textContent).
 * @param {HTMLElement} container
 * @param {{ executed: number, passed: number, failed: number, pending: number, suites: object[] }} report
 */
export function renderTestReport(container, report) {
    while (container.firstChild) {
        container.removeChild(container.firstChild);
    }

    const summaryCard = document.createElement('section');
    summaryCard.className = 'summary-card';
    summaryCard.dataset.status = report.failed === 0 ? 'all-passed' : 'has-failures';

    const stats = document.createElement('div');
    stats.className = 'summary-stats';

    const totalEl = document.createElement('span');
    totalEl.textContent = `Ejecutadas: ${report.executed}`;

    const passEl = document.createElement('span');
    passEl.className = 'stat-pass';
    passEl.textContent = `Aprobadas: ${report.passed}`;

    const failEl = document.createElement('span');
    failEl.className = 'stat-fail';
    failEl.textContent = `Fallidas: ${report.failed}`;

    const pendingEl = document.createElement('span');
    pendingEl.className = 'stat-pending';
    pendingEl.textContent = `Pendientes: ${report.pending}`;

    stats.append(totalEl, passEl, failEl, pendingEl);
    summaryCard.appendChild(stats);

    const note = document.createElement('p');
    note.className = 'limits-note';
    note.textContent = 'Nota: los límites operativos (1 MiB CLI, 20.000 líneas, 4.096 chars/línea, 2 MiB JSON, 32 niveles, 5.000 ms timeout) son provisionales hasta las pruebas integrales de Fase 8.';
    summaryCard.appendChild(note);

    container.appendChild(summaryCard);

    for (const suite of report.suites) {
        const suiteBlock = document.createElement('section');
        suiteBlock.className = 'suite-block';

        const title = document.createElement('h2');
        title.className = 'suite-title';
        title.textContent = suite.name;
        suiteBlock.appendChild(title);

        const list = document.createElement('ul');
        list.className = 'test-list';

        for (const testCase of suite.cases) {
            const item = document.createElement('li');
            item.className = 'test-item';

            const badge = document.createElement('span');
            badge.className = `badge ${testCase.passed ? 'badge-pass' : 'badge-fail'}`;
            badge.textContent = testCase.passed ? 'PASS' : 'FAIL';

            const label = document.createElement('span');
            label.textContent = testCase.name;

            item.append(badge, label);

            if (!testCase.passed && testCase.error) {
                const errBox = document.createElement('div');
                errBox.className = 'error-detail';
                errBox.textContent = testCase.error;
                item.appendChild(errBox);
            }

            list.appendChild(item);
        }

        suiteBlock.appendChild(list);
        container.appendChild(suiteBlock);
    }
}
