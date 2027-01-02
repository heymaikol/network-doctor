#!/bin/sh
# Turn the website's TypeScript (site/ts/*.ts) into the page scripts Jekyll
# serves (site/assets/*.js). esbuild runs as a Go tool from tools/go.mod, so
# building the site needs Go and nothing else. Type checking is separate and
# runs in CI: see the "Check the website's TypeScript" step in pages.yml.
#
# Each file stays a classic script of its own: no bundling, no modules, and no
# minifying, so a browser's view-source still reads like the source. Scripts in
# site/ts/inline/ go to site/_includes/ instead, for the layout to inline in
# the <head> where they must run before the page is drawn.
set -eu
cd "$(dirname "$0")/.."
go tool -modfile=tools/go.mod esbuild site/ts/*.ts \
  --outdir=site/assets --target=es2020 --charset=utf8 --log-level=warning "$@"
exec go tool -modfile=tools/go.mod esbuild site/ts/inline/*.ts \
  --outdir=site/_includes --target=es2020 --charset=utf8 --log-level=warning "$@"
