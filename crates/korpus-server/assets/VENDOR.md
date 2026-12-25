# Vendored browser assets

These files are self-hosted under `/assets/...` by the Korpus server. No CDN,
Node build, or client-side SPA framework is used.

| Package | Version | File in this directory | Licence | Source |
| --- | --- | --- | --- | --- |
| `@tabler/core` | 1.8.5 | `tabler.min.css` | MIT | https://registry.npmjs.org/@tabler/core/-/core-1.8.5.tgz (`package/dist/css/tabler.min.css`) |
| `@fontsource-variable/inter` | 5.3.2 | `inter-latin-wght-normal.woff2` | SIL OFL 1.1 | https://registry.npmjs.org/@fontsource-variable/inter/-/inter-5.3.2.tgz (`package/files/inter-latin-wght-normal.woff2`) |
| `htmx.org` | 2.0.11 | `htmx.min.js` | 0BSD | https://registry.npmjs.org/htmx.org/-/htmx.org-2.0.11.tgz (`package/dist/htmx.min.js`) |
| `@tabler/icons` | 3.62.0 | `icons/alert-triangle.svg`, `icons/device-desktop.svg`, `icons/file-search.svg`, `icons/shield-check.svg` | MIT | https://registry.npmjs.org/@tabler/icons/-/icons-3.62.0.tgz (`package/icons/outline/*.svg`) |

## Licence files

- `licenses/Tabler-MIT.txt` — MIT licence text taken from the upstream
  `tabler/tabler` repository `LICENSE`
  (https://raw.githubusercontent.com/tabler/tabler/master/LICENSE) and
  matching the copyright header in `tabler.min.css`. The `@tabler/core` npm
  tarball bundles only third-party `dist/libs/*/LICENSE` files, not a root
  `LICENSE`.
- `licenses/Tabler-Icons-MIT.txt` — copied from `package/LICENSE` in the
  `@tabler/icons` tarball.
- `licenses/Inter-OFL.txt` — copied from `package/LICENSE` in the
  `@fontsource-variable/inter` tarball.
- `licenses/HTMX-0BSD.txt` — copied from `package/LICENSE` in the `htmx.org`
  tarball.

## Notes

- Tabler's CSS already bundles Bootstrap 5. No Tabler JavaScript, Popper, or
  Tabler icon webfont is vendored because the templates use no JavaScript
  components.
- The trailing `/*# sourceMappingURL=tabler.min.css.map */` comment was
  removed from `tabler.min.css` because no source map is shipped.
- Only the outline SVG icons actually used by the templates are vendored.
