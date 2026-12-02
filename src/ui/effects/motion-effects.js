/**
 * Microinteracciones visuales progresivas para GRIMORIO GUI.
 * Solo añade clases y variables CSS a elementos existentes; no crea, elimina ni
 * reordena nodos. Respeta dispositivos táctiles y prefers-reduced-motion.
 */
export function initMotionEffects(rootElement) {
    if (!rootElement || typeof window === 'undefined' || typeof document === 'undefined') {
        return { destroy() {}, active: false };
    }

    const media = typeof window.matchMedia === 'function'
        ? window.matchMedia('(prefers-reduced-motion: reduce)')
        : null;
    const coarsePointer = typeof window.matchMedia === 'function'
        ? window.matchMedia('(hover: none), (pointer: coarse)').matches
        : false;
    const reducedMotion = Boolean(media && media.matches);

    if (reducedMotion) {
        return { destroy() {}, active: false };
    }

    let intersectionObserver = null;
    let mutationObserver = null;
    let pointerFrame = null;
    let pendingCard = null;
    let pendingX = 50;
    let pendingY = 50;
    const observed = new WeakSet();

    const revealTargets = '.view-header, .card, .app-footer';
    const reveal = (element) => {
        if (!(element instanceof HTMLElement) || observed.has(element)) return;
        observed.add(element);
        const siblingIndex = element.parentElement
            ? Array.prototype.indexOf.call(element.parentElement.children, element)
            : 0;
        element.style.transitionDelay = `${Math.min(siblingIndex * 55, 220)}ms`;
        element.classList.add('motion-reveal');
        if (intersectionObserver) {
            intersectionObserver.observe(element);
        } else {
            element.classList.add('is-visible');
        }
    };

    const scan = (scope) => {
        if (scope instanceof HTMLElement && scope.matches(revealTargets)) reveal(scope);
        if (scope && typeof scope.querySelectorAll === 'function') {
            scope.querySelectorAll(revealTargets).forEach(reveal);
        }
    };

    if ('IntersectionObserver' in window) {
        intersectionObserver = new IntersectionObserver((entries) => {
            entries.forEach((entry) => {
                if (!entry.isIntersecting) return;
                entry.target.classList.add('is-visible');
                intersectionObserver.unobserve(entry.target);
            });
        }, { threshold: 0.08, rootMargin: '0px 0px -28px 0px' });
    }

    scan(rootElement);

    if ('MutationObserver' in window) {
        mutationObserver = new MutationObserver((records) => {
            records.forEach((record) => record.addedNodes.forEach((node) => {
                if (node instanceof HTMLElement) scan(node);
            }));
        });
        mutationObserver.observe(rootElement, { childList: true, subtree: true });
    }

    const commitCardPointer = () => {
        pointerFrame = null;
        if (!pendingCard || !rootElement.contains(pendingCard)) return;
        pendingCard.style.setProperty('--card-x', `${pendingX.toFixed(1)}%`);
        pendingCard.style.setProperty('--card-y', `${pendingY.toFixed(1)}%`);
    };

    const handlePointerMove = (event) => {
        if (coarsePointer || event.pointerType === 'touch') return;
        const card = event.target instanceof Element ? event.target.closest('.card') : null;
        if (!card || !rootElement.contains(card)) return;
        const rect = card.getBoundingClientRect();
        if (!rect.width || !rect.height) return;

        pendingCard = card;
        pendingX = Math.max(0, Math.min(100, ((event.clientX - rect.left) / rect.width) * 100));
        pendingY = Math.max(0, Math.min(100, ((event.clientY - rect.top) / rect.height) * 100));

        if (pointerFrame === null) {
            if (typeof window.requestAnimationFrame === 'function') {
                pointerFrame = window.requestAnimationFrame(commitCardPointer);
            } else {
                commitCardPointer();
            }
        }
    };

    const handlePointerOut = (event) => {
        const card = event.target instanceof Element ? event.target.closest('.card') : null;
        if (!card || (event.relatedTarget instanceof Node && card.contains(event.relatedTarget))) return;
        card.style.removeProperty('--card-x');
        card.style.removeProperty('--card-y');
        if (pendingCard === card) pendingCard = null;
    };

    rootElement.addEventListener('pointermove', handlePointerMove, { passive: true });
    rootElement.addEventListener('pointerout', handlePointerOut, { passive: true });

    return {
        active: true,
        destroy() {
            if (intersectionObserver) intersectionObserver.disconnect();
            if (mutationObserver) mutationObserver.disconnect();
            if (pointerFrame !== null && typeof window.cancelAnimationFrame === 'function') {
                window.cancelAnimationFrame(pointerFrame);
                pointerFrame = null;
            }
            pendingCard = null;
            rootElement.removeEventListener('pointermove', handlePointerMove);
            rootElement.removeEventListener('pointerout', handlePointerOut);
        }
    };
}
