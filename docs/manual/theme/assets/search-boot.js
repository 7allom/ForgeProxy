'use strict';

/* global elasticlunr */

// Builds an elasticlunr index in the browser on first search from the compact
// document list emitted into searchindex.js, and adapts window.search to the
// configuration shape expected by the vendored mdBook searcher.js.
window.forgeManualBuildSearchIndex = function () {
    const search = window.search || {};
    const docs = Array.isArray(search.docs) ? search.docs : [];
    const doc_urls = [];

    const idx = elasticlunr(function () {
        this.addField('title');
        this.addField('body');
        this.addField('breadcrumbs');
        this.setRef('id');
    });

    for (let i = 0; i < docs.length; i++) {
        const d = docs[i];
        const id = String(d.id !== undefined ? d.id : i);
        doc_urls.push(d.url || '');
        idx.addDoc({
            id: id,
            title: d.title || '',
            body: d.body || '',
            breadcrumbs: d.breadcrumbs || d.title || '',
        });
    }

    search.doc_urls = doc_urls;
    search.index = idx.toJSON();
    search.results_options = {
        teaser_word_count: 30,
        limit_results: 30,
    };
    search.search_options = {
        bool: 'AND',
        expand: true,
        fields: {
            title: { boost: 2 },
            body: { boost: 1 },
            breadcrumbs: { boost: 0 },
        },
    };
    window.search = search;
};

// Persist selected theme and sidebar state across local file:// chapter
// navigations via URL query parameters (?theme=...&sidebar=...), because
// Firefox's strict_origin_policy isolates localStorage and clears window.name
// between separate file:// HTML files.
(function persistFileUrlPrefs() {
    const VALID_THEMES = ['light', 'rust', 'coal', 'navy', 'ayu', 'default_theme'];

    function currentPrefs() {
        const params = new URLSearchParams(window.location.search);
        let theme = params.get('theme');
        if (!VALID_THEMES.includes(theme)) {
            theme = null;
            try {
                const saved = localStorage.getItem('mdbook-theme');
                if (VALID_THEMES.includes(saved)) {
                    theme = saved;
                }
            } catch (e) { }
        }
        let sidebar = params.get('sidebar');
        if (sidebar !== 'visible' && sidebar !== 'hidden') {
            sidebar = null;
            try {
                const saved = localStorage.getItem('mdbook-sidebar');
                if (saved === 'visible' || saved === 'hidden') {
                    sidebar = saved;
                }
            } catch (e) { }
        }
        return { theme, sidebar };
    }

    function applyPrefsToHref(rawHref, prefs) {
        if (!rawHref || rawHref.startsWith('#') || rawHref.startsWith('http://') ||
            rawHref.startsWith('https://') || rawHref.startsWith('mailto:') ||
            rawHref.startsWith('javascript:')) {
            return rawHref;
        }
        const hashIdx = rawHref.indexOf('#');
        const beforeHash = hashIdx >= 0 ? rawHref.slice(0, hashIdx) : rawHref;
        const hashPart = hashIdx >= 0 ? rawHref.slice(hashIdx) : '';
        const qIdx = beforeHash.indexOf('?');
        const pathPart = qIdx >= 0 ? beforeHash.slice(0, qIdx) : beforeHash;
        if (!pathPart.endsWith('.html')) {
            return rawHref;
        }
        const params = new URLSearchParams(qIdx >= 0 ? beforeHash.slice(qIdx + 1) : '');
        if (prefs.theme && prefs.theme !== 'default_theme') {
            params.set('theme', prefs.theme);
        } else {
            params.delete('theme');
        }
        if (prefs.sidebar === 'hidden') {
            params.set('sidebar', 'hidden');
        } else {
            params.delete('sidebar');
        }
        const qs = params.toString();
        return pathPart + (qs ? '?' + qs : '') + hashPart;
    }

    function syncAllLinks(prefs) {
        const links = document.querySelectorAll('a[href]');
        for (let i = 0; i < links.length; i++) {
            const a = links[i];
            const raw = a.getAttribute('href');
            const updated = applyPrefsToHref(raw, prefs);
            if (updated !== raw) {
                a.setAttribute('href', updated);
            }
        }
    }

    function syncCurrentUrl(prefs) {
        try {
            const url = new URL(window.location.href);
            if (prefs.theme && prefs.theme !== 'default_theme') {
                url.searchParams.set('theme', prefs.theme);
            } else {
                url.searchParams.delete('theme');
            }
            if (prefs.sidebar === 'hidden') {
                url.searchParams.set('sidebar', 'hidden');
            } else {
                url.searchParams.delete('sidebar');
            }
            history.replaceState({}, document.title, url.toString());
        } catch (e) { }
    }

    const prefs = currentPrefs();
    syncAllLinks(prefs);

    const themeList = document.getElementById('mdbook-theme-list');
    if (themeList) {
        themeList.addEventListener('click', function (e) {
            const btn = e.target && e.target.closest ? e.target.closest('button.theme') : null;
            if (!btn || !btn.id) {
                return;
            }
            const chosen = btn.id.replace(/^mdbook-theme-/, '');
            if (!VALID_THEMES.includes(chosen)) {
                return;
            }
            prefs.theme = chosen;
            syncAllLinks(prefs);
            syncCurrentUrl(prefs);
        });
    }

    const sidebarToggle = document.getElementById('mdbook-sidebar-toggle-anchor');
    if (sidebarToggle) {
        sidebarToggle.addEventListener('change', function () {
            prefs.sidebar = sidebarToggle.checked ? 'visible' : 'hidden';
            syncAllLinks(prefs);
            syncCurrentUrl(prefs);
        });
    }

    // Also propagate preferences to dynamically inserted search result links.
    const searchResults = document.getElementById('mdbook-searchresults');
    if (searchResults && typeof MutationObserver !== 'undefined') {
        const observer = new MutationObserver(function () {
            syncAllLinks(prefs);
        });
        observer.observe(searchResults, { childList: true });
    }
})();
