# How the pages look (1.0.195)

The administration, the portal and the sign-in pages come in one of two **looks**:

| Look | What it is |
|---|---|
| **Classic** (`classic`, the default) | the look acme has always had: dark, the system face. The stylesheets of `web/assets/`. |
| **Spectro** (`spectro`) | the look of the `spectro-ui` fork (RadomirNadvornik/ACME): the Spectro design system's tokens, flat cards, the Zalando Sans and Roboto Mono faces, sentence case - in a **dark**, a **light** or the **device's own** scheme. The stylesheets of `web/assets/looks/spectro/`. |

Everything works the same in both: the pages, their scripts and what they ask the daemon are one
and the same - only the stylesheets differ.

## Choosing

- **For everybody** - *Settings → Appearance → For everybody* (a full administrator), or on the
  server `acme --set ui_look=spectro` and `acme --set ui_theme=light` (`dark`, `light`,
  `system`). The pages open in it until somebody chooses their own.
- **For oneself** - *Settings → Appearance → For you alone*, or under one's name → *Your account →
  Appearance*: kept with the account (`prefs.look`, `prefs.theme`, `/api/auth/prefs`); empty is
  "as the server". The page is drawn again in it at once.
- The browser keeps the look in the `acme_look` and `acme_theme` cookies, so the sign-in pages
  and the portal come in it too (`acme_look_pick()` in `web/acme-page.php`: the person's own, then
  the cookie before anybody signs in, then the server's).

`<html>` carries `data-look` and `data-theme`; the Spectro look's colours are `light-dark()` pairs
and `data-theme` sets the page's `color-scheme` (`system` follows `prefers-color-scheme`).

## The Spectro look's stylesheets

`web/assets/looks/spectro/` holds a copy of **every** stylesheet of `web/assets/`, plus
`theme.css` (the tokens: colours, faces, type scale, radii, depth), loaded first. A page asks for
a stylesheet through `acme_css($file, $look)`, which gives the Spectro copy in the Spectro look;
the portal's scripts load theirs from the same folder (`window.ACME_LOOK`).

A change to a classic stylesheet reaches its Spectro copy by a three-way merge:

```
python3 tools/look_sync.py           # merge what changed since the last sync; exit 1 on a conflict
python3 tools/look_sync.py --check   # only say whether a sync is needed
```

`tools/looks/spectro/base/` keeps the classic stylesheets as they were at the last sync. The
release tool runs the sync before it packs anything, and stops on a conflict (left in the copy
between `<<<<<<<` and `>>>>>>>`, to be settled by hand). A new classic stylesheet is copied as it
is.

The Spectro copies name colours, sizes and radii only through `theme.css`'s tokens:

```
python3 tools/ui_lint.py   # a colour, type size, radius or upper case of a Spectro sheet's own
```

`ui_lint.py` skips `@media print` and what stands between `/* ui-lint: off - why */` and
`/* ui-lint: on */` (a picture of something else's look: the report as it is printed, the
previews of the looks); a single line can say `ui-lint: keep`. A colour added to a classic
stylesheet, merged into its copy, is one it reports: give it a token there.

### The tokens

| For | Use |
|---|---|
| the page, a card, a nested field | `--bg`, `--panel`, `--panel2` (`--surface-base`, `--surface-main`, `--surface-main-variant`); `--surface-main-dim` a hovered row, `--surface-control` a button or a field, `--surface-front` a popover |
| text | `--tx`, `--tx-dim`, `--tx-mut`; `--on-solid` on a solid status or brand fill |
| state | `--ok`, `--warn`, `--crit`, `--info`, `--violet`, `--load`, `--accent`; `--ok-bg` … a 14 % tint |
| a quiet badge | `--surface-{green,amber,red,blue,violet,neutral}-subtle` with `--text-on-…-subtle` |
| telling things apart | `--cat-teal`, `--cat-cyan`, `--cat-indigo`, `--cat-pink`, `--cat-rose`, `--cat-lime`, `--cat-brown` |
| lines | `--line`, `--border-subtle`, `--border-strong`, `--border-shiny` |
| depth | `--elevation`, `--elevation-raised`, `--embossment`, `--focus-ring`, `--shadow` |
| faces | `--face` (Zalando Sans), `--mono` (Roboto Mono) |

A colour at an opacity is `color-mix(in oklch, var(--x) 30%, transparent)`. Type: 10 12 13 16 19
22 27 32 (40 / 48 for a figure on its own) px. Radii: 4, 6, 12, 999 px.

The faces are in `web/assets/fonts/` (their licences in its README): served from this server,
as the pages' Content-Security-Policy allows fonts from it only.
