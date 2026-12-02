/**
 * Helpers DOM estrictamente seguros basados en createElement y textContent.
 * No utilizan inyección directa de marcado HTML en el DOM.
 */

export function clearElement(el) {
    while (el.firstChild) {
        el.removeChild(el.firstChild);
    }
}

export function el(tag, options = {}, ...children) {
    const node = document.createElement(tag);
    if (options.className) {
        node.className = options.className;
    }
    if (options.id) {
        node.id = options.id;
    }
    if (options.text !== undefined && options.text !== null) {
        node.textContent = String(options.text);
    }
    if (options.type) {
        node.type = options.type;
    }
    if (options.value !== undefined) {
        node.value = options.value;
    }
    if (options.placeholder) {
        node.placeholder = options.placeholder;
    }
    if (options.forId) {
        node.htmlFor = options.forId;
    }
    if (options.disabled === true) {
        node.disabled = true;
    }
    if (options.attrs && typeof options.attrs === 'object') {
        for (const [k, v] of Object.entries(options.attrs)) {
            if (v !== undefined && v !== null) {
                node.setAttribute(k, String(v));
            }
        }
    }
    if (options.onClick) {
        node.addEventListener('click', options.onClick);
    }
    for (const child of children) {
        if (child === null || child === undefined || child === false) {
            continue;
        }
        if (typeof child === 'string' || typeof child === 'number') {
            node.appendChild(document.createTextNode(String(child)));
        } else {
            node.appendChild(child);
        }
    }
    return node;
}

export function createBadge(text, variant = 'neutral') {
    return el('span', { className: `badge badge--${variant}`, text });
}

export function createAlertBox({ kind = 'info', title, messages = [] }) {
    const list = messages.length > 0
        ? el('ul', { className: 'alert__list' }, ...messages.map((m) => el('li', { text: m })))
        : null;
    return el(
        'div',
        { className: `alert alert--${kind}`, attrs: { role: kind === 'error' ? 'alert' : 'status' } },
        title ? el('strong', { className: 'alert__title', text: title }) : null,
        list
    );
}
