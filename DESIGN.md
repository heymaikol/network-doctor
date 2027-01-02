---
name: Network Doctor website
description: Quiet product pages that let the real diagnostic session do the explaining.
colors:
  paper: "#f8f5ed"
  ink: "#182a2c"
  action: "#185c55"
  help-surface: "#e8eeeb"
  paper-dark-theme: "#111c1b"
  ink-dark-theme: "#f1f3e9"
  action-dark-theme: "#a1dbc6"
  help-surface-dark-theme: "#203632"
---
# Network Doctor website

## Overview

A field guide with a working demonstration. The homepage persuades by showing what the tool does; guides and reference pages are designed for reading, not conversion.

## Colors

Use the Signal & Paper tokens in `site/_includes/signal-paper-common.css` for the homepage, documentation, and service page. Warm paper separates the reading surface from the darker terminal evidence; teal identifies actions in both themes. Outlines that mark something to click use `--control-line`, which keeps 3:1 against the page. Preserve visible labels and focus indicators as well as color. Both themes follow the computer's setting until a visitor picks Light or Dark with the switch in the header, which is kept only in their browser. Write dark colours under a plain `@media (prefers-color-scheme: dark)` rule, never joined to another condition, so that the switch can turn them on and off.

## Typography

Use local Signal Serif for prominent editorial headings, with Georgia and serif fallbacks. Preload it so first visits show it, and keep its accompanying license; the design must remain readable if the font does not load. Use system sans for body text and monospace for terminal output and commands.

## Layout

Show the promise and Install first, then a plain-language result taken from real tool output, then how it works and the real terminal demonstration. Give the demonstration room to breathe. Keep a single-column reading order on phones. Documentation retains its navigation and readable text column; do not move the documentation index onto the homepage.

## Components

Use native media controls without autoplay. Provide a plain-language caption and a written transcript with its download link. Keep Install as the homepage's only filled primary action. Use Lucide icons sparingly, with human-readable labels. Keep one quiet Personal Network Diagnosis link with the relevant privacy disclosure nearby.

## Do's and Don'ts

- Preserve useful incoming anchors and documentation routes.
- Show concise, concrete next steps. Do not add badge rows, decorative card grids, or decorative motion. Repeat a card only for parallel choices a visitor picks between, such as symptoms or steps.
- Before shipping substantial website changes, use Impeccable to critique the current render, distill and design, then audit, polish, and get independent visual review. For small edits, use only the relevant playbooks.
