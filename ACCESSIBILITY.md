# Accessibility

## Scope and verification status

SOC console, tables, maps, charts and reports. Check text alternatives and dynamic updates.

Keyboard users can skip directly to the main content. The current console view is exposed through `aria-current`. When the console locks, the operator dialog keeps focus within its controls and returns it to the lock button after sign-in. The sign-in form, search field, global filters and map controls have accessible names in both languages. The language selector is available before sign-in.

The Playwright navigation smoke test covers keyboard focus, lock and unlock, the language switch, the skip link and the current view. Manual checks with screen readers, contrast and zoom remain in scope.

The attack-origins map provides a keyboard-reachable, screen-reader data-table equivalent of its points (country, event count, sessions, GeoIP accuracy) so its information is not conveyed by position or colour alone; point severity is encoded by both colour and size, the live-update control is a labelled toggle, and the pulse animation is gated behind `prefers-reduced-motion`.

An additional focused browser check (`tests/browser/a11y_keyboard_smoke.cjs`) guards that the search box, time-window selector, language toggle and navigation items stay in the tab order, that activating a navigation item sets `aria-current="page"`, and that the operator sign-in dialog keeps keyboard focus trapped within the overlay.

Reflow (WCAG 2.2 AA 1.4.10) is checked at 320 and 360 CSS px by `tests/browser/reflow_smoke.cjs`: no horizontal page scrolling appears, and the map's screen-reader data-table stays in the DOM inside a visually-hidden block wrapper (keeping it on the `<table>` itself kept the table's intrinsic width and leaked horizontal scroll).

Text contrast (WCAG 2.2 AA 1.4.3) of the design-system text tokens is checked by `tests/browser/contrast_smoke.cjs`, which computes each token's effective background by walking up to the first opaque ancestor and asserts ≥ 4.5:1 (normal) / 3:1 (large). The small 10px secondary labels sit closest to the threshold; they use `#738da1` (≥ 5.1:1 on the console backgrounds).

Screen-reader semantics are checked by `tests/browser/sr_semantics_smoke.cjs`: every visible interactive control exposes an accessible name, the chart/map graphics are `role="img"` with a name, the page provides nav / main / banner landmarks and a live region for dynamic status, and the viewport meta permits zoom (no `user-scalable=no` / `maximum-scale`, WCAG 2.2 AA 1.4.4). Reflow at 400% zoom is covered by the 320 CSS px reflow check. Assessment with real assistive-technology software (screen readers, magnifiers) still requires a human and remains an ongoing objective.

Accessibility is an ongoing objective. Automated checks do not replace manual assessment with assistive technology. This statement does not certify WCAG conformance. Lack of reported issues does not establish the absence of barriers.

## Environments and limitations

See the [README](README.md) for runtime requirements. Runtime support does not imply compatibility with every assistive technology. Record browser, operating system, screen reader or terminal versions when testing. Third-party components and exported documents require separate assessment.

## Report a barrier

Open an [accessibility issue](https://github.com/chiaraberti13/AEGIS-NEXUS/issues/new?template=accessibility.yml) with the task, steps, expected result and environment, including assistive technology if used. No diagnosis or health information is required. Use examples without personal data. Follow the [security policy](SECURITY.md) for sensitive reports.

## Contribution expectations

- Check keyboard access, focus order and visible focus where applicable.
- Provide clear labels, understandable errors and text alternatives for meaningful images and charts.
- Do not communicate essential information through colour, sound or motion alone.
- Check zoom and readability and respect reduced-motion preferences where applicable.
- Record steps, versions, outcomes and limitations, distinguishing automated and manual checks.

The maintainer coordinates reports and updates this statement as evidence changes. Barriers preventing essential tasks receive priority.

## Chart data tables / Tabelle dei grafici

Choose **Show data** below either timeline or the heatmap to open a keyboard-accessible table. Time intervals use UTC. The heatmap table lists intervals with recorded activity. An empty table reports that no data was observed.

Seleziona **Mostra dati** sotto una delle timeline o sotto la heatmap per aprire la tabella da tastiera. Gli intervalli sono in UTC. La tabella della heatmap elenca gli intervalli con attività registrata. Una tabella vuota segnala che non sono stati osservati dati.

The console announces explicit telemetry loads and refresh failures in a status region. It preserves previously displayed data during a failed refresh.

La console annuncia i caricamenti espliciti della telemetria e gli errori di aggiornamento in una regione di stato. Durante un errore conserva i dati già visualizzati.
