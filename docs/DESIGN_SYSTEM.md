# Design system — AEGIS-NEXUS

<p align="center"><a href="#english">English</a> · <a href="#italiano">Italiano</a></p>

> Standard grafici e identità visiva di **AEGIS-NEXUS**. Questo documento è una **specifica da applicare**, non una dichiarazione di completamento: la sezione *Stato di implementazione / Implementation status* distingue ciò che è realizzato da ciò che resta da verificare.

## English

### Role in the ecosystem

AEGIS-NEXUS belongs to the same visual family as the other repositories of the ecosystem. The **canonical source of the shared design system is `COMPTIA-SECURITY-SY0-701`** (Studio Design System v2, `src/ds/`): it defines the reference tokens, themes, header, components and the contrast gate. AEGIS-NEXUS does **not** vendor the React kit (Python + Flask, server-rendered templates); it **reproduces the same visual language** in its own stack, consuming equivalent values rather than copying the kit verbatim. When the canonical kit changes, re-align the values below; never diverge the identity.

### Identity and palette (verified from `assets/banner.svg`)

Deep navy-slate surfaces, a single cyan primary, semantic accents. These values are the real ones used in the product banner and badges and are the identity anchor.

| Role | Token intent | Value |
| --- | --- | --- |
| Canvas / background | darkest surface | `#0B1117` |
| Surface | raised surface | `#111827` |
| Surface subtle | panels, insets | `#18222D` |
| Stroke | borders, dividers | `#334155` |
| Ink | primary text | `#E6EDF3` |
| Ink muted | secondary text | `#94A3B8` · `#8B949E` |
| Primary | brand / category accent | `#22D3EE` (cyan) |
| Status / warning | attention, "active" | `#F2C94C` (gold) |
| Success | positive state | `#2EA043` · `#4ADE80` |
| Danger | error, blocked | `#F87171` |
| Secondary accent | languages / tags | `#8B5CF6` (violet) |

Colour **never carries meaning alone**: every state is also text and/or an icon.

### Themes

- Dark is the reference identity (the palette above). A light sibling — cool blue-grey paper, navy ink, the same cyan primary — is designed separately, never a mechanical inversion.
- Theme choice is persisted locally; with no stored choice, the operating-system preference (`prefers-color-scheme`) decides and is followed live.
- `color-scheme`, `meta[name="theme-color"]` and native form controls follow the active theme. Code and terminal surfaces stay dark in both themes.

### Shape, type, spacing, motion

- **Radius:** 8 px controls, 12 px cards, 16 px modals, full-pill for chips.
- **Type:** Inter (UI) + JetBrains Mono (code/terminal), a clear type scale (xs→3xl) with consistent line height.
- **Spacing:** a 4 px scale; minimum interactive target **44 px**; header height ~56 px.
- **Motion:** short, purposeful transitions; **all motion is removed** under `prefers-reduced-motion: reduce`.

### Components

Header with brand and theme/language controls; tabs/segmented navigation; buttons (primary, ghost, danger, success, link, small, icon, block); inputs, selects, textareas, checkboxes, switches; cards, panels, callouts, alerts; dialog (modal and drawer) with Escape close, focus return and a skip-to-content link. Application-specific styling may only *consume* the shared values, never redefine the chrome.

### Accessibility (WCAG 2.2 AA — target)

Keyboard path for every flow; visible focus; contrast ≥ 4.5:1 for text and ≥ 3:1 for UI components and chart marks; explicit empty / error / loading states; accessible names on icon-only actions; responsive from 320 px to large desktop; readable under zoom. Do **not** declare WCAG 2.2 AA conformance without reproducible evidence.

### Bilingual UI

Italian and English parity for navigation, labels, errors and content; centralized i18n catalogues, no hardcoded strings, key parity and fallback verified. Code, API and commits in English; internal governance in Italian.

### Implemented tokens (`static/styles.css`, first `:root` rule)

These are the values the running app actually uses (they differ slightly from the banner palette above; aligning them is tracked in the roadmap). **Rule: never write a literal that equals a token value — use `var(--token)`.** `tests/test_design_tokens.py` enforces it and keeps a ratchet on the remaining hex literals.

| Family | Tokens |
| --- | --- |
| Base | `--bg`, `--panel`, `--panel-2`, `--line`, `--line-strong`, `--text`, `--muted`, `--shadow` |
| Semantic accents | `--cyan`, `--green`, `--amber`, `--red`, `--violet`, `--blue` |
| Surfaces | `--surface-input`, `--surface-raised`, `--surface-menu`, `--surface-sunken`, `--surface-deep` |
| Text | `--text-strong`, `--text-bright`, `--text-soft`, `--text-subtle`, `--text-faint` |
| Lines | `--line-control`, `--line-subtle`, `--line-hover`, `--line-faint`, `--line-dim` |
| Focus / accent | `--focus`, `--accent-warm`, `--accent-sand` |
| Radius | `--radius-2xs` 2, `--radius-xs` 5, `--radius-sm` 6, `--radius` 7, `--radius-md` 8, `--radius-lg` 9, `--radius-xl` 10, `--radius-2xl` 12, `--radius-3xl` 20, `--radius-pill` 999 px, `--radius-round` 50% |
| Font size | `--fs-3xs` 9, `--fs-2xs` 10, `--fs-micro` 10.5, `--fs-xs` 11, `--fs-sm` 12, `--fs-md` 13, `--fs-base` 14, `--fs-lg` 15, `--fs-xl` 18, `--fs-2xl` 22, `--fs-3xl` 24, `--fs-4xl` 26 px |
| Spacing (padding, margin, gap) | `--sp-N` where N is the value in px: 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 14, 16, 18, 20, 24, 26 |
| Component tokens | every other colour, shadow and animation duration is a token named after its component and role (`--<component>-bg`, `-fg`, `-border`, `-fill`, `-stroke`, `--shadow-<component>`, `--motion-<component>-<kind>`); stacking `--z-1`…`--z-5`, `--z-10`, `--z-modal` |
| Shared palettes | relation graph `--kind-default/-mitre/-cve/-ioc/-credential/-command/-intel`; map `--marker-outline`, `--marker-outline-soft`, `--marker-ink`; states `--ok-text`, `--ok-border`, `--bad-text`, `--warn-soft`, `--warn-text`, `--warn-border`, `--sev-critical-text`, `--peak`, `--link-soft`, `--text-meta`, `--line-card`, `--accent-border` |

**Rule: no design value outside `:root`.** In covered properties — colours (hex, `rgb()`, `rgba()`, `hsl()`), `box-shadow`, animation durations, `font-size`, `border-radius`, `padding`/`margin`/`gap`, `z-index` — write `var(--token)`, never a literal. Not tokenised on purpose: layout geometry (width, height, offsets, grid tracks), `line-height`, `letter-spacing`, negative margins. When you need a new value, add a token to `:root` first. `tests/test_design_tokens.py` enforces all of this; a computed-style comparison of every element in every view proved the tokenisation changed nothing.

Reusable components (CSS classes): `.panel`, KPI card + `.kpi-hint`, `.badge` / severity badges, `.btn` (compact, icon), `.nav-item`, tables, `.empty` / `.mini-empty`, `<details class="fold">` (progressive disclosure), `.next-steps` (what to do next), `.quality-card`, bar/timeline charts with a text-table alternative.

### Stato di implementazione / Implementation status

AEGIS-NEXUS renders its interface from Python/Flask templates and static assets; the shared identity is applied there via its own CSS.

- Palette and identity: **verified** from `assets/banner.svg` (values above).
- Theme switching, full token set, component parity, WCAG 2.2 AA audit and IT/EN parity in the rendered product: **to verify** with real browser evidence; track in `docs/ROADMAP.md`.
- No pixel-perfect parity with the canonical React kit is claimed.

---

<a id="italiano"></a>
## Italiano

### Ruolo nell'ecosistema

AEGIS-NEXUS appartiene alla stessa famiglia visiva degli altri repository. La **fonte canonica del design system condiviso è `COMPTIA-SECURITY-SY0-701`** (Studio Design System v2, `src/ds/`): definisce token di riferimento, temi, header, componenti e il gate di contrasto. AEGIS-NEXUS **non** vendorizza il kit React (Python + Flask, server-rendered templates); **riproduce lo stesso linguaggio visivo** nel proprio stack, consumando valori equivalenti anziché copiare il kit. Quando il kit canonico cambia, riallineare i valori sottostanti; non divergere mai sull'identità.

### Identità e palette (verificata da `assets/banner.svg`)

Superfici blu-navy profonde, un unico primario cyan, accenti semantici. I valori sono quelli reali del banner e dei badge del prodotto e costituiscono l'ancora dell'identità.

| Ruolo | Intento del token | Valore |
| --- | --- | --- |
| Sfondo / canvas | superficie più scura | `#0B1117` |
| Superficie | superficie rialzata | `#111827` |
| Superficie tenue | pannelli, incassi | `#18222D` |
| Bordo | bordi, separatori | `#334155` |
| Testo | testo primario | `#E6EDF3` |
| Testo attenuato | testo secondario | `#94A3B8` · `#8B949E` |
| Primario | accento di marchio/categoria | `#22D3EE` (cyan) |
| Stato / attenzione | «attivo», avvisi | `#F2C94C` (oro) |
| Successo | stato positivo | `#2EA043` · `#4ADE80` |
| Pericolo | errore, bloccato | `#F87171` |
| Accento secondario | lingue / tag | `#8B5CF6` (viola) |

Il colore **non veicola mai da solo un significato**: ogni stato è anche testo e/o icona.

### Temi

- Lo scuro è l'identità di riferimento (palette sopra). Il tema chiaro — carta blu-grigia, inchiostro navy, stesso primario cyan — è progettato a parte, mai un'inversione meccanica.
- La scelta del tema è persistita localmente; in assenza di scelta vale la preferenza di sistema (`prefers-color-scheme`), seguita in tempo reale.
- `color-scheme`, `meta[name="theme-color"]` e i controlli nativi seguono il tema attivo. Codice e terminale restano scuri in entrambi i temi.

### Forma, tipografia, spaziatura, movimento

- **Raggi:** 8 px controlli, 12 px card, 16 px modali, pillola piena per i chip.
- **Tipografia:** Inter (UI) + JetBrains Mono (codice/terminale), scala tipografica chiara (xs→3xl) con interlinea coerente.
- **Spaziatura:** scala da 4 px; bersaglio interattivo minimo **44 px**; altezza header ~56 px.
- **Movimento:** transizioni brevi e motivate; **tutto il movimento è rimosso** con `prefers-reduced-motion: reduce`.

### Componenti

Header con marchio e controlli tema/lingua; navigazione a tab/segmenti; pulsanti (primario, ghost, pericolo, successo, link, piccolo, icona, blocco); input, select, textarea, checkbox, switch; card, pannelli, callout, alert; dialog (modale e drawer) con chiusura Escape, ritorno del focus e collegamento salta-contenuto. Lo stile applicativo può solo *consumare* i valori condivisi, mai ridefinire la cornice.

### Accessibilità (WCAG 2.2 AA — obiettivo)

Percorso da tastiera per ogni flusso; focus visibile; contrasto ≥ 4,5:1 per il testo e ≥ 3:1 per componenti e grafici; stati vuoto / errore / caricamento espliciti; nomi accessibili sulle azioni a sola icona; responsive da 320 px al desktop ampio; leggibilità sotto zoom. **Non** dichiarare la conformità WCAG 2.2 AA senza evidenze riproducibili.

### Interfaccia bilingue

Parità italiano/inglese per navigazione, etichette, errori e contenuti; cataloghi i18n centralizzati, nessuna stringa hardcoded, parità delle chiavi e fallback verificati. Codice, API e commit in inglese; governance interna in italiano.

### Token implementati (`static/styles.css`, prima regola `:root`)

Sono i valori che l'app in esecuzione usa davvero (differiscono leggermente dalla palette del banner sopra; l'allineamento è tracciato in roadmap). **Regola: non scrivere mai un valore letterale uguale a quello di un token — usa `var(--token)`.** `tests/test_design_tokens.py` la fa rispettare e mantiene un tetto (ratchet) sui letterali esadecimali residui.

| Famiglia | Token |
| --- | --- |
| Base | `--bg`, `--panel`, `--panel-2`, `--line`, `--line-strong`, `--text`, `--muted`, `--shadow` |
| Accenti semantici | `--cyan`, `--green`, `--amber`, `--red`, `--violet`, `--blue` |
| Superfici | `--surface-input`, `--surface-raised`, `--surface-menu`, `--surface-sunken`, `--surface-deep` |
| Testo | `--text-strong`, `--text-bright`, `--text-soft`, `--text-subtle`, `--text-faint` |
| Linee | `--line-control`, `--line-subtle`, `--line-hover`, `--line-faint`, `--line-dim` |
| Focus / accento | `--focus`, `--accent-warm`, `--accent-sand` |
| Raggi | `--radius-2xs` 2, `--radius-xs` 5, `--radius-sm` 6, `--radius` 7, `--radius-md` 8, `--radius-lg` 9, `--radius-xl` 10, `--radius-2xl` 12, `--radius-3xl` 20, `--radius-pill` 999 px, `--radius-round` 50% |
| Corpo del testo | `--fs-3xs` 9, `--fs-2xs` 10, `--fs-micro` 10,5, `--fs-xs` 11, `--fs-sm` 12, `--fs-md` 13, `--fs-base` 14, `--fs-lg` 15, `--fs-xl` 18, `--fs-2xl` 22, `--fs-3xl` 24, `--fs-4xl` 26 px |
| Spaziatura (padding, margini, gap) | `--sp-N` dove N è il valore in px: 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 14, 16, 18, 20, 24, 26 |
| Token di componente | ogni altro colore, ombra e durata di animazione è un token col nome del componente e del ruolo (`--<componente>-bg`, `-fg`, `-border`, `-fill`, `-stroke`, `--shadow-<componente>`, `--motion-<componente>-<tipo>`); livelli `--z-1`…`--z-5`, `--z-10`, `--z-modal` |
| Palette condivise | grafo relazioni `--kind-default/-mitre/-cve/-ioc/-credential/-command/-intel`; mappa `--marker-outline`, `--marker-outline-soft`, `--marker-ink`; stati `--ok-text`, `--ok-border`, `--bad-text`, `--warn-soft`, `--warn-text`, `--warn-border`, `--sev-critical-text`, `--peak`, `--link-soft`, `--text-meta`, `--line-card`, `--accent-border` |

**Regola: nessun valore di design fuori da `:root`.** Nelle proprietà coperte — colori (hex, `rgb()`, `rgba()`, `hsl()`), `box-shadow`, durate delle animazioni, `font-size`, `border-radius`, `padding`/`margin`/`gap`, `z-index` — scrivi `var(--token)`, mai un letterale. Non sono tokenizzati di proposito: geometria di layout (larghezze, altezze, offset, colonne della griglia), `line-height`, `letter-spacing`, margini negativi. Se serve un valore nuovo, aggiungi prima il token in `:root`. `tests/test_design_tokens.py` lo fa rispettare; un confronto degli stili calcolati di ogni elemento in ogni vista ha dimostrato che la tokenizzazione non ha cambiato nulla.

Componenti riusabili (classi CSS): `.panel`, card KPI + `.kpi-hint`, `.badge` / badge di severità, `.btn` (compact, icona), `.nav-item`, tabelle, `.empty` / `.mini-empty`, `<details class="fold">` (disclosure progressiva), `.next-steps` (cosa fare ora), `.quality-card`, grafici a barre/cronologia con alternativa in tabella testuale.

### Stato di implementazione

AEGIS-NEXUS renders its interface from Python/Flask templates and static assets; the shared identity is applied there via its own CSS.

- Palette e identità: **verificate** da `assets/banner.svg` (valori sopra).
- Cambio tema, set completo di token, parità dei componenti, audit WCAG 2.2 AA e parità IT/EN nel prodotto renderizzato: **da verificare** con evidenze da browser reale; tracciare in `docs/ROADMAP.md`.
- Non si dichiara parità pixel-perfect con il kit React canonico.
