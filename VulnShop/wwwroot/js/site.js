/* VulnShop SQLi Lab — site.js */

document.addEventListener('DOMContentLoaded', function () {

    // ── Syntax-highlight all SQL panels ──────────────────────────────────────
    document.querySelectorAll('pre code.language-sql').forEach(el => {
        hljs.highlightElement(el);
    });

    // ── Click-to-copy payload codes ──────────────────────────────────────────
    document.querySelectorAll('.payload-code').forEach(el => {
        el.title = 'Click to copy';
        el.addEventListener('click', function () {
            navigator.clipboard.writeText(this.textContent.trim()).then(() => {
                const orig = this.textContent;
                this.textContent = '✓ Copied!';
                this.style.color = '#56d364';
                setTimeout(() => {
                    this.textContent = orig;
                    this.style.color = '';
                }, 1200);
            });
        });
    });

    // ── Mode tab: persist mode in form's hidden input ─────────────────────────
    document.querySelectorAll('[data-mode-tab]').forEach(btn => {
        btn.addEventListener('click', function () {
            const mode   = this.dataset.modeTab;
            const form   = document.querySelector(this.dataset.targetForm);
            if (form) {
                let inp = form.querySelector('[name="mode"]');
                if (!inp) {
                    inp = document.createElement('input');
                    inp.type = 'hidden';
                    inp.name = 'mode';
                    form.appendChild(inp);
                }
                inp.value = mode;
            }
            // Toggle active state
            document.querySelectorAll('[data-mode-tab]').forEach(b => b.classList.remove('active'));
            this.classList.add('active');
        });
    });

    // ── Auto-scroll log viewer to top ─────────────────────────────────────────
    const logContainer = document.getElementById('log-container');
    if (logContainer) logContainer.scrollTop = 0;

    // ── SQL display: highlight injected portion ───────────────────────────────
    document.querySelectorAll('.sql-display').forEach(el => {
        const qs = new URLSearchParams(window.location.search);
        ['q', 'id', 'user', 'username', 'role'].forEach(param => {
            const val = qs.get(param);
            if (val && el.textContent.includes(val)) {
                const escaped = val.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
                el.innerHTML = el.innerHTML.replace(
                    new RegExp(escaped, 'g'),
                    `<span class="inject">${val}</span>`
                );
            }
        });
    });

});
