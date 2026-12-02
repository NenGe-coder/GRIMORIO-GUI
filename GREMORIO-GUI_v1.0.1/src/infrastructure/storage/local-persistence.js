import { ERROR_CATEGORIES, ERROR_CODES, createDomainError } from '../../core/common/errors.js';
import { ok, err, isErr } from '../../core/common/result.js';
import { inspectTextSecrets } from '../../core/security/secret-redactor.js';
import { deepFreeze } from '../../core/ir/ir-value.js';

export const PERSISTENCE_STORAGE_KEY = 'netconfig_auditor_prefs_v1';
export const PERSISTENCE_SCHEMA_VERSION = '1.0.0';
const MAX_PERSISTENCE_BYTES = 4096;
const ALLOWED_THEMES = new Set(['dark', 'light']);

/**
 * Persistencia local OPCIONAL y restringida exclusivamente a preferencias no sensibles
 * de interfaz (tema y consentimiento). Desactivada por defecto; nunca almacena
 * credenciales, secretos ni configuraciones de red.
 */
export function createLocalPreferencesStore(storage = null) {
    const resolvedStorage = storage !== null
        ? storage
        : (typeof window !== 'undefined' && window.localStorage ? window.localStorage : null);

    let memoryConsent = false;
    let memoryTheme = 'dark';

    function safeReadStoredPrefs() {
        if (!resolvedStorage || typeof resolvedStorage.getItem !== 'function') {
            return { consented: false, theme: memoryTheme };
        }
        try {
            const raw = resolvedStorage.getItem(PERSISTENCE_STORAGE_KEY);
            if (!raw || typeof raw !== 'string') {
                return { consented: false, theme: 'dark' };
            }
            if (raw.length > MAX_PERSISTENCE_BYTES) {
                resolvedStorage.removeItem(PERSISTENCE_STORAGE_KEY);
                return { consented: false, theme: 'dark' };
            }
            const parsed = JSON.parse(raw);
            if (
                !parsed ||
                typeof parsed !== 'object' ||
                parsed.schemaVersion !== PERSISTENCE_SCHEMA_VERSION ||
                parsed.consented !== true
            ) {
                return { consented: false, theme: 'dark' };
            }
            const safeTheme = ALLOWED_THEMES.has(parsed.theme) ? parsed.theme : 'dark';
            return { consented: true, theme: safeTheme };
        } catch {
            return { consented: false, theme: 'dark' };
        }
    }

    const initial = safeReadStoredPrefs();
    memoryConsent = initial.consented;
    memoryTheme = initial.theme;

    return Object.freeze({
        getState() {
            return deepFreeze({
                consented: memoryConsent,
                theme: memoryTheme,
                storageAvailable: Boolean(resolvedStorage && typeof resolvedStorage.setItem === 'function'),
                schemaVersion: PERSISTENCE_SCHEMA_VERSION
            });
        },

        setTheme(theme) {
            if (!ALLOWED_THEMES.has(theme)) {
                return err(
                    createDomainError({
                        code: ERROR_CODES.INVALID_TYPE,
                        category: ERROR_CATEGORIES.INPUT_FORMAT,
                        message: `Tema inválido: "${String(theme)}".`,
                        path: 'theme'
                    })
                );
            }
            const secCheck = inspectTextSecrets(theme, { path: 'theme' });
            if (isErr(secCheck) || secCheck.value.hasSecrets) {
                return err(
                    createDomainError({
                        code: ERROR_CODES.SECURITY_SECRET,
                        category: ERROR_CATEGORIES.SECURITY_SECRET,
                        message: 'Preferencia rechazada por regla de seguridad.',
                        path: 'theme'
                    })
                );
            }
            memoryTheme = theme;
            if (!memoryConsent || !resolvedStorage || typeof resolvedStorage.setItem !== 'function') {
                return ok(this.getState());
            }
            try {
                const serialized = JSON.stringify({
                    schemaVersion: PERSISTENCE_SCHEMA_VERSION,
                    consented: true,
                    theme: memoryTheme
                });
                if (serialized.length > MAX_PERSISTENCE_BYTES) {
                    return err(
                        createDomainError({
                            code: ERROR_CODES.SIZE_LIMIT_EXCEEDED,
                            category: ERROR_CATEGORIES.INPUT_LIMIT,
                            message: 'Las preferencias superan el límite de almacenamiento local.',
                            path: 'localStorage'
                        })
                    );
                }
                resolvedStorage.setItem(PERSISTENCE_STORAGE_KEY, serialized);
                return ok(this.getState());
            } catch {
                return err(
                    createDomainError({
                        code: ERROR_CODES.INTERNAL,
                        category: ERROR_CATEGORIES.INTERNAL,
                        message: 'No se pudieron guardar las preferencias en localStorage.',
                        path: 'localStorage'
                    })
                );
            }
        },

        setConsent(consented) {
            memoryConsent = Boolean(consented);
            if (!memoryConsent) {
                return this.clear();
            }
            return this.setTheme(memoryTheme);
        },

        clear() {
            memoryConsent = false;
            if (resolvedStorage && typeof resolvedStorage.removeItem === 'function') {
                try {
                    resolvedStorage.removeItem(PERSISTENCE_STORAGE_KEY);
                } catch {
                    // Ignorar fallo de almacenamiento bloqueado por políticas del navegador
                }
            }
            return ok(this.getState());
        }
    });
}
