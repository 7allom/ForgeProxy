# Third-Party Notices

The files in this directory (`css/`, `js/`, `searcher/`) are vendored unmodified
from [mdBook](https://github.com/rust-lang/mdBook) **v0.5.4**
(`crates/mdbook-html/front-end/`).

- **mdBook front-end assets** (`css/*.css`, `js/book.js`, `searcher/searcher.js`):
  Licensed under the Mozilla Public License, Version 2.0 (see `LICENSE` in this
  directory).
- **highlight.js** (`js/highlight.js`): BSD-3-Clause (header preserved in file).
- **clipboard.js** (`js/clipboard.min.js`): MIT (header preserved in file).
- **elasticlunr.js** (`searcher/elasticlunr.min.js`): MIT (header preserved in file).
- **mark.js** (`searcher/mark.min.js`): MIT (header preserved in file).

Do not mix ForgeProxy-authored code into the files in this directory.
ForgeProxy's own template, theme overrides, and search bootstrap live outside
`vendor/`.
