import { runAllSuites, renderTestReport } from './test-harness.js';

import './unit/limits-and-input.test.js';
import './unit/safe-json.test.js';
import './unit/ir-value-and-validator.test.js';
import './unit/secret-redactor.test.js';
import './unit/ir-migrator.test.js';
import './unit/ir-normalizer.test.js';
import './unit/config-builder.test.js';
import './unit/parser-engine.test.js';
import './unit/capabilities.test.js';
import './unit/generation-gate.test.js';
import './unit/generators.test.js';
import './unit/cisco-generator-exhaustive.test.js';
import './unit/mikrotik-generator-exhaustive.test.js';
import './unit/audit-rules-and-registry.test.js';
import './unit/audit-engine.test.js';
import './unit/cisco-ios-adapter.test.js';
import './unit/mikrotik-ros-adapter.test.js';
import './unit/config-importer.test.js';
import './unit/difference-and-classifier.test.js';
import './unit/ir-comparator.test.js';
import './unit/ui-and-exporter.test.js';
import './integration/pipeline.test.js';
import './integration/stage2-gate.test.js';
import './integration/stage3-generators.test.js';
import './integration/stage4-exhaustive.test.js';
import './integration/phase4-audit.test.js';
import './integration/phase5-import-audit.test.js';
import './integration/phase6-comparator.test.js';
import './integration/phase7-ui.test.js';
import './integration/phase8-consolidation.test.js';
import './integration/phase9-e2e-acceptance.test.js';

/**
 * Inicializa la ejecución de todas las pruebas registradas al cargar el documento.
 */
async function bootstrapTests() {
    const container = document.getElementById('test-results');
    if (!container) {
        return;
    }

    const report = await runAllSuites();
    renderTestReport(container, report);
    document.body.dataset.testsCompleted = 'true';
}

bootstrapTests();
