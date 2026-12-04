# How the pages look

The administration and the portal are drawn on one set of design tokens - the Spectro design
system's - in **`web/assets/theme.css`**. It is loaded first on every page (`acme_head()` in
`web/acme-page.php`); every other stylesheet names colours, faces, sizes and radii through its
variables, never by value.

## Colour schemes

Every colour in `theme.css` is a `light-dark()` pair. Which half shows is the page's
`color-scheme`, set by `data-theme` on `<html>`:

| `data-theme` | the pages |
|---|---|
| `dark` | dark - the default |
| `light` | light |
| `system` | as the device is set (`prefers-color-scheme`) |

A person chooses under their name → *Appearance*. The choice is kept with the account
(`prefs.theme`, `/api/auth/prefs`) and in the `acme_theme` cookie, so the sign-in page and the
portal come in the same scheme; `acme_theme_pick()` reads it for the page.

## The tokens

| For | Use |
|---|---|
| the page, a card, a nested field | `--bg`, `--panel`, `--panel2` (Spectro `--surface-base`, `--surface-main`, `--surface-main-variant`); `--surface-main-dim` for a hovered row, `--surface-control` for a button or a field, `--surface-front` for a popover |
| text | `--tx`, `--tx-dim`, `--tx-mut`; `--on-solid` on a solid status or brand fill |
| state | `--ok`, `--warn`, `--crit`, `--info`, `--violet`, `--load`, `--accent` (the brand); `--ok-bg` … a 14 % tint |
| a quiet badge | `--surface-{green,amber,red,blue,violet,neutral}-subtle` with `--text-on-…-subtle` |
| telling things apart | `--cat-teal`, `--cat-cyan`, `--cat-indigo`, `--cat-pink`, `--cat-rose`, `--cat-lime`, `--cat-brown` - not for a state |
| lines | `--line` (= `--border`), `--border-subtle`, `--border-strong`, `--border-shiny` (a card's top edge) |
| depth | `--elevation` (a card, a button), `--elevation-raised` (a popover), `--embossment` (a field), `--focus-ring`; `--shadow` as the colour of a shadow of one's own |
| faces | `--face` (Zalando Sans), `--mono` (Roboto Mono); headings take `--font-axes-headings` |

A colour at an opacity is `color-mix(in oklch, var(--x) 30%, transparent)`, a blend of two is
`color-mix(in oklch, var(--x) 30%, var(--panel))`.

## The scales

- **Type**, px: 10 12 13 16 19 22 27 32, and 40 / 48 for a figure on its own. 13 is the body.
- **Radii**, px: 4 (a chip), 6 (a control), 12 (a card), 999 (a pill); `50%` for a circle.
- **Case**: labels, headings and badges as they are written - no `text-transform: uppercase`.

## The components

- **Card** - `--panel`, `--border-subtle` with a `--border-shiny` top edge, `--elevation`, radius 12.
- **Tile** (`.card.metric`) - a sentence-case label with a dot in the state's colour; the
  number in the text colour, coloured only for `warn` and `crit`.
- **Badge** (`.tag`) - a pill on a subtle tint; a state (`ok`, `warn`, `crit`, `info`, `load`)
  carries a dot as well, so it reads without the colour.
- **Button** (`.btn`) - the control surface, `--border-strong`, radius 6; `.primary` solid in
  the brand colour with `--on-solid`; the keyboard's focus is `--focus-ring`.
- **Field** - the control surface, sunk with `--embossment`; focus in the brand colour.
- **Table** - headings in `--tx-dim`, rows lit by `--surface-main-dim` on hover.

## Checking

```
python3 tools/ui_lint.py              # no colour, size, radius or upper case of a stylesheet's own
python3 tools/ui_gallery.py OUTDIR    # every tab and pane, dark and light, desktop and phone
```

`ui_lint.py` skips `@media print` and what stands between `/* ui-lint: off - why */` and
`/* ui-lint: on */` - a mock-up of something else's look (the report as it is mailed, a
phone, Jira's blues). A single line can say `ui-lint: keep` (a QR code's white). Say why, each
time.
