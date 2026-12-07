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

// Persist selected theme and sidebar state in window.name so preferences survive
// navigation between local file:// pages in browsers with per-file localStorage
// isolation (such as Firefox's strict_origin_policy).
(function persistFileUrlPrefs() {
    function readState() {
        try {
            if (window.name && window.name.startsWith('{"forgeManual":true')) {
                return JSON.parse(window.name);
            }
        } catch (e) { }
        return { forgeManual: true };
    }

    function writeState(patch) {
        try {
            const state = Object.assign(readState(), patch, { forgeManual: true });
            window.name = JSON.stringify(state);
        } catch (e) { }
    }

    const themeList = document.getElementById('mdbook-theme-list');
    if (themeList) {
        themeList.addEventListener('click', function (e) {
            const btn = e.target && e.target.closest ? e.target.closest('button.theme') : null;
            if (!btn || !btn.id) {
                return;
            }
            const chosen = btn.id.replace(/^mdbook-theme-/, '');
            writeState({ theme: chosen });
        });
    }

    const sidebarToggle = document.getElementById('mdbook-sidebar-toggle-anchor');
    if (sidebarToggle) {
        sidebarToggle.addEventListener('change', function () {
            writeState({ sidebar: sidebarToggle.checked ? 'visible' : 'hidden' });
        });
    }
})();
