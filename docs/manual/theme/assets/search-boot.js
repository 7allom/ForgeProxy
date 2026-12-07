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
