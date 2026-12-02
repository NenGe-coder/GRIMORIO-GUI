/**
 * Controlador ligero del efecto Pointer Spotlight mediante variables CSS --mouse-x y --mouse-y.
 * Respeta prefers-reduced-motion y dispositivos táctiles, sin interferir con clics ni selección.
 */

const DEFAULT_SPOTLIGHT_X = '50vw';
const DEFAULT_SPOTLIGHT_Y = '32vh';

/**
 * Inicializa el seguimiento fluido del puntero optimizado con requestAnimationFrame.
 * @returns {{ destroy: () => void, active: boolean }}
 */
export function initPointerSpotlight() {
    if (typeof window === 'undefined' || typeof document === 'undefined' || !document.documentElement) {
        return { destroy() {}, active: false };
    }

    const rootStyle = document.documentElement.style;
    rootStyle.setProperty('--mouse-x', DEFAULT_SPOTLIGHT_X);
    rootStyle.setProperty('--mouse-y', DEFAULT_SPOTLIGHT_Y);

    const hasMatchMedia = typeof window.matchMedia === 'function';
    const reducedMotion = hasMatchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    const coarsePointer = hasMatchMedia && window.matchMedia('(hover: none), (pointer: coarse)').matches;

    if (reducedMotion || coarsePointer) {
        return { destroy() {}, active: false };
    }

    let rafId = null;
    let nextX = Math.round((window.innerWidth || 1280) * 0.5);
    let nextY = Math.round((window.innerHeight || 800) * 0.32);

    const commitCoords = () => {
        rafId = null;
        rootStyle.setProperty('--mouse-x', `${nextX}px`);
        rootStyle.setProperty('--mouse-y', `${nextY}px`);
    };

    const handlePointerMove = (ev) => {
        if (ev.pointerType === 'touch') {
            return;
        }
        nextX = Math.round(ev.clientX);
        nextY = Math.round(ev.clientY);
        if (rafId === null) {
            if (typeof window.requestAnimationFrame === 'function') {
                rafId = window.requestAnimationFrame(commitCoords);
            } else {
                commitCoords();
            }
        }
    };

    const handlePointerLeave = () => {
        if (rafId !== null && typeof window.cancelAnimationFrame === 'function') {
            window.cancelAnimationFrame(rafId);
            rafId = null;
        }
        rootStyle.setProperty('--mouse-x', DEFAULT_SPOTLIGHT_X);
        rootStyle.setProperty('--mouse-y', DEFAULT_SPOTLIGHT_Y);
    };

    window.addEventListener('pointermove', handlePointerMove, { passive: true });
    document.addEventListener('pointerleave', handlePointerLeave, { passive: true });

    return {
        active: true,
        destroy() {
            if (rafId !== null && typeof window.cancelAnimationFrame === 'function') {
                window.cancelAnimationFrame(rafId);
                rafId = null;
            }
            window.removeEventListener('pointermove', handlePointerMove);
            document.removeEventListener('pointerleave', handlePointerLeave);
        }
    };
}
