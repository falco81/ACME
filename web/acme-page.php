<?php
/**
 * acme-page.php — what both pages share: the headers, the languages, the head.
 *
 * Included by index.php (the portal) and admin/index.php (the
 * administration pages), never a page of its own. Everything here is how
 * isemon's dashboard draws itself, so that the two look and behave alike:
 * one nonce per page in the Content-Security-Policy, nothing loaded from
 * anywhere but this server, and the words swapped into the chosen language
 * before the browser paints them.
 */
declare(strict_types=1);

if (PHP_SAPI !== 'cli' && isset($_SERVER['SCRIPT_FILENAME'])
        && realpath((string) $_SERVER['SCRIPT_FILENAME']) === realpath(__FILE__)) {
    http_response_code(404);
    exit;
}

// Kept equal to acmelib/__init__.py by tools/release.py (--bump writes it, a
// build refuses a difference): the pages' version, and the assets' cache key.
const ACME_VERSION = '1.0.262';
const ACME_LANG_CODE = '/^[a-z]{2,3}(-[A-Za-z0-9]{2,8})?$/';

header('Cache-Control: no-cache, no-store, must-revalidate');
header('Pragma: no-cache');
header('X-Content-Type-Options: nosniff');
header('Referrer-Policy: no-referrer');

/* The address bar, as it was typed. nginx counts sign-in attempts by looking
   for api=login in it, and PHP takes the last of two `api=` or decodes `%61pi`
   into `api` where nginx does not; a request written so that the two read it
   differently is nobody's, and is refused before either page looks at it. */
$acme_query = (string) ($_SERVER['QUERY_STRING'] ?? '');
if (substr_count($acme_query, 'api=') > 1 || preg_match('/(^|&)[^=&]*%/', $acme_query)
    // ...nor in its value (1.0.33): api=lo%67in is login to PHP and not to
    // nginx, which then counted no sign-in attempt at all. No endpoint name
    // has anything to escape.
    || preg_match('/(^|&)api=[^&]*[%+]/', $acme_query)
    // ...nor a name PHP reads otherwise than nginx (1.0.61): "+api=login" is
    // api=login to PHP, its leading space dropped, and not to nginx's count.
    || preg_match('/(^|&)(?![A-Za-z0-9_-]*(=|&|$))/', $acme_query)) {
    http_response_code(400);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode(['ok' => false, 'error' => 'that address is not one of this page\'s']);
    exit;
}
unset($acme_query);

$nonce = base64_encode(random_bytes(16));
/** The page's Content-Security-Policy - sent again by a page whose sign-in watches its card
    (1.0.113), with the certificate's port of this name among the places it may load a picture
    from (1.0.114: the check is a picture - connect-src stays 'self'): that one check and
    nothing else. */
function acme_csp(string $img = ''): void
{
    global $nonce;
    header("Content-Security-Policy: default-src 'self'; "
         . "script-src 'self' 'nonce-$nonce'; "
         . "style-src 'self' 'unsafe-inline'; style-src-elem 'self' 'nonce-$nonce'; "
         . "img-src 'self' data:" . ($img !== '' ? ' ' . $img : '') . "; connect-src 'self'; font-src 'self'; object-src 'none'; "
         . "base-uri 'none'; form-action 'self'; frame-ancestors 'none'");
}
acme_csp();

/** The certificate's port, for the check of the card (1.0.113): https://<this name>:<port>, or ''
    when the sign-in watches no card. $card: what whoami / /api/portal/me said of it. The name is
    the one this page was reached by, an IPv6 address in its brackets as the Host header has it
    (and as the page's location.hostname does). An IPv6 address is no host-source a CSP takes
    (1.0.115, the kit's 4th edition: a browser drops https://[v6]:port, and every check was
    blocked): such a page gets 'https:' - any https picture; scripts stay nonce-only and
    connect-src 'self'. */
function acme_card_origin($card): string
{
    if (!is_array($card)) {
        return '';
    }
    $port = (int) ($card['port'] ?? 0);
    $host = preg_replace('/:\d{1,5}\z/', '', (string) ($_SERVER['HTTP_HOST'] ?? ''));
    if ($port < 1024 || $port > 65535 || $port === 443
            || preg_match('/^([A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?|\[[0-9A-Fa-f:.]{2,45}\])\z/', (string) $host) !== 1) {
        return '';
    }
    if ($host[0] === '[') {
        return 'https:';
    }
    return 'https://' . $host . ':' . $port;
}

function h($value): string
{
    return htmlspecialchars((string) $value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

/* The body as it came, objects kept objects (1.0.61): decoded into arrays,
   {} went on to the daemon as [] and was refused as "not an object". */
function sent_json(): object
{
    $raw = file_get_contents('php://input');
    $got = $raw === false || $raw === '' ? null : json_decode($raw, false);
    return is_object($got) ? $got : new stdClass();
}

function sent_body(): array
{
    $raw = file_get_contents('php://input');
    $got = $raw === false || $raw === '' ? null : json_decode($raw, true);
    return is_array($got) ? $got : [];
}

/* ---- the languages ---------------------------------------------------------
   Exactly isemon's: every word is English in the code, and a file in lang/
   says what each English text is in that language. A file that is missing or
   broken is simply not offered, and the page is the English it always was. */
function acme_lang_dir(): string
{
    return __DIR__ . '/lang';
}

function acme_langs(): array
{
    static $known = null;
    if ($known !== null) {
        return $known;
    }
    $known = [];
    foreach (@glob(acme_lang_dir() . '/*.json') ?: [] as $file) {
        $code = basename($file, '.json');
        if (!preg_match(ACME_LANG_CODE, $code) || !is_readable($file)) {
            continue;
        }
        $fh = @fopen($file, 'rb');
        if (!$fh) {
            continue;
        }
        $head = (string) @fread($fh, 8192);
        fclose($fh);
        if (!preg_match('/"_meta"\s*:\s*(\{[^{}]*\})/s', $head, $m)) {
            continue;
        }
        $meta = json_decode($m[1], true);
        if (!is_array($meta) || ($meta['code'] ?? '') !== $code) {
            continue;
        }
        $name = trim((string) ($meta['name'] ?? ''));
        $known[$code] = ['code' => $code, 'name' => $name !== '' ? $name : $code,
                         'english' => trim((string) ($meta['english'] ?? $name)) ?: $code,
                         'file' => $file, 'mtime' => (int) @filemtime($file)];
    }
    ksort($known);
    return $known;
}

function acme_lang_pack(string $code): ?array
{
    $langs = acme_langs();
    if (!isset($langs[$code])) {
        return null;
    }
    $raw = @file_get_contents($langs[$code]['file']);
    $all = is_string($raw) ? json_decode($raw, true) : null;
    if (!is_array($all)) {
        return null;
    }
    $pack = ['code' => $code, 'strings' => [], 'patterns' => [], 'rich' => []];
    foreach (['strings', 'patterns', 'rich'] as $part) {
        foreach (($all[$part] ?? []) as $entry) {
            if (!is_array($entry)) {
                continue;
            }
            $from = (string) ($entry['source'] ?? '');
            $to   = (string) ($entry['text'] ?? '');
            // a pattern the same in both still has its slots translated (1.0.80)
            if ($from === '' || $to === '' || ($to === $from && $part !== 'patterns')) {
                continue;
            }
            if ($part === 'patterns') {
                $pack[$part][] = [$from, $to];
            } else {
                $pack[$part][$from] = $to;
            }
        }
    }
    $pack['strings'] = (object) $pack['strings'];
    $pack['rich']    = (object) $pack['rich'];
    return $pack;
}

/** The language a page is drawn in: the person's own choice, then this
    browser's, then what the installation says, then English. */
function acme_lang_pick(?array $me, string $default): string
{
    $want = '';
    if ($me && isset($me['prefs']) && is_array($me['prefs'])) {
        $want = (string) ($me['prefs']['lang'] ?? '');
    }
    if ($want === '') {
        $want = (string) ($_COOKIE['acme_lang'] ?? '');
    }
    if ($want === '') {
        $want = $default;
    }
    $langs = acme_langs();
    return ($want !== '' && isset($langs[$want])) ? $want : 'en';
}

/** The pages' look (1.0.195): "classic" (the default, as before) or "spectro" (the spectro-ui
    fork's), and the Spectro look's colours: "dark", "light" or "system". The person's own choice,
    then this browser's cookie, then the server's (Settings → Appearance). Returned as
    ['look' => ..., 'theme' => ...]. */
function acme_look_pick(?array $me, array $server, bool $cookie = true): array
{
    $out = [];
    foreach (['look' => ['classic', 'spectro'], 'theme' => ['dark', 'light', 'system']] as $k => $ok) {
        $want = '';
        if ($me && isset($me['prefs']) && is_array($me['prefs'])) {
            $want = (string) ($me['prefs'][$k] ?? '');
        }
        if ($want === '' && !$me && $cookie) {
            $want = (string) ($_COOKIE['acme_' . $k] ?? '');
        }
        if ($want === '' || !in_array($want, $ok, true)) {
            $want = (string) ($server[$k] ?? '');
        }
        $out[$k] = in_array($want, $ok, true) ? $want : $ok[0];
    }
    return $out;
}

/** A person's own look and colours as kept with the account ('' each: as the server). The
    account's prefs can come as an object (an empty one) - never read as an array then. */
function acme_look_own(?array $me): array
{
    $p = ($me && isset($me['prefs']) && is_array($me['prefs'])) ? $me['prefs'] : [];
    $look = (string) ($p['look'] ?? '');
    $theme = (string) ($p['theme'] ?? '');
    return ['look' => in_array($look, ['classic', 'spectro'], true) ? $look : '',
            'theme' => in_array($theme, ['dark', 'light', 'system'], true) ? $theme : ''];
}

/** Keep this browser's cookies in step with a signed-in person's look, so the pages drawn
    before anybody signs in (and the portal) come in it too. */
function acme_look_remember(?array $me, array $look): void
{
    if (!$me) {
        return;
    }
    foreach ($look as $k => $v) {
        if (($_COOKIE['acme_' . $k] ?? '') !== $v) {
            setcookie('acme_' . $k, $v, ['expires' => time() + 365 * 86400, 'path' => '/',
                      'secure' => acme_https(), 'httponly' => false, 'samesite' => 'Strict']);
        }
    }
}

/** Where a stylesheet of the pages is for a look: the Spectro look has its own copy of each
    (web/assets/looks/spectro/, tools/look_sync.py keeps them in step); the classic look, or a
    sheet Spectro has no copy of, is the one in assets/. */
function acme_css(string $file, string $look, string $base = '/'): string
{
    $dir = __DIR__ . '/assets/';
    $rel = 'assets/' . $file;
    if ($look === 'spectro' && is_file($dir . 'looks/spectro/' . $file)) {
        $rel = 'assets/looks/spectro/' . $file;
    }
    return $base . $rel . '?v=' . ACME_VERSION . '-' . (int) @filemtime(__DIR__ . '/' . $rel);
}

/** Answer `?api=lang` - one language's texts as a script - and stop. */
function acme_serve_lang(): void
{
    $code = (string) ($_GET['code'] ?? '');
    $pack = preg_match(ACME_LANG_CODE, $code) ? acme_lang_pack($code) : null;
    header('Content-Type: application/javascript; charset=utf-8');
    if ($pack === null) {
        header('Cache-Control: no-store');
        echo "/* no such language here: the page stays in English */\n";
        exit;
    }
    header('Cache-Control: private, max-age=31536000, immutable');
    header_remove('Pragma');
    echo 'window.ACME_LANG_PACK = '
        . json_encode($pack, JSON_UNESCAPED_UNICODE | JSON_HEX_TAG | JSON_HEX_AMP
                             | JSON_UNESCAPED_SLASHES) . ";\n";
    exit;
}

/** The language list, English first. */
function acme_lang_list(): array
{
    $langs = acme_langs();
    $out = [isset($langs['en'])
        ? ['code' => 'en', 'name' => $langs['en']['name'], 'english' => $langs['en']['english']]
        : ['code' => 'en', 'name' => 'English', 'english' => 'English']];
    foreach ($langs as $one) {
        if ($one['code'] !== 'en') {
            $out[] = ['code' => $one['code'], 'name' => $one['name'], 'english' => $one['english']];
        }
    }
    return $out;
}

/** Requests that were never this page's: refused before anything is read,
    as on isemon - JSON only, same origin only, a few hundred bytes. */
function acme_guard_post(): void
{
    $told = (int) ($_SERVER['CONTENT_LENGTH'] ?? 0);
    $kind = strtolower((string) ($_SERVER['CONTENT_TYPE'] ?? ''));
    /* A database being put back (1.0.10, as isemon's): the file itself as the
       body, with a header of ours a form on another page cannot send, and a
       kind such a form cannot send without asking either. Never multipart. */
    // ...and a new version of acme sent from the pages, the same way (1.0.37).
    $restore = in_array(($_GET['api'] ?? ''), ['db-restore', 'upgrade-package', 'rbackup-upload'], true)
        && strpos($kind, 'application/octet-stream') === 0
        && (string) ($_SERVER['HTTP_X_ACME_RESTORE'] ?? '') === '1';
    if ($told > 8 * 1024 * 1024 && !$restore) {
        http_response_code(413);
        header('Content-Type: application/json; charset=utf-8');
        echo json_encode(['ok' => false, 'error' => 'that is too much to send here']);
        exit;
    }
    $from = (string) ($_SERVER['HTTP_SEC_FETCH_SITE'] ?? '');
    /* A browser that says nothing of where the request came from, but sends
       an Origin of another site (1.0.101): refused as a cross-site one. */
    $origin = (string) ($_SERVER['HTTP_ORIGIN'] ?? '');
    $foreign = false;
    if ($from === '' && $origin === 'null') {
        $foreign = true;            // a sandboxed or data: page of an old browser (1.0.52)
    } elseif ($from === '' && $origin !== '') {
        $oh = strtolower((string) parse_url($origin, PHP_URL_HOST));
        $op = parse_url($origin, PHP_URL_PORT);
        $hh = strtolower((string) ($_SERVER['HTTP_HOST'] ?? ''));
        $want = $oh . ($op ? ':' . $op : '');
        // the scheme and the port too (1.0.52): another service of the same host counted as this
        $scheme = strtolower((string) parse_url($origin, PHP_URL_SCHEME));
        $tls = !empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off';
        $foreign = $oh === '' || $hh !== $want || $scheme !== ($tls ? 'https' : 'http');
    }
    if ((strpos($kind, 'application/json') !== 0 && !$restore)
            || ($from !== '' && $from !== 'same-origin' && $from !== 'none') || $foreign) {
        http_response_code(403);
        header('Content-Type: application/json; charset=utf-8');
        echo json_encode(['ok' => false, 'error' => 'that request did not come from this page']);
        exit;
    }
}

/** The head of a page: the language, the words-swapper, the style. $look is acme_look_pick()'s:
    the Spectro look puts its tokens (theme.css) first and its own acme.css (1.0.195). */
function acme_head(string $title, string $lang, bool $load, string $nonce, string $base,
                   array $look = ['look' => 'classic', 'theme' => 'dark']): void
{
    $spectro = ($look['look'] ?? '') === 'spectro';
    $langs = acme_langs();
    $v = ACME_VERSION . '-' . (int) @filemtime(__DIR__ . '/assets/acme.css')
       . '-' . (int) @filemtime(__DIR__ . '/assets/core.js');
    echo "<meta charset=\"utf-8\">\n";
    echo "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n";
    echo '<title>' . h($title) . "</title>\n";
    echo '<link rel="icon" href="' . h($base) . 'assets/favicon.svg" type="image/svg+xml">' . "\n";
    // On a home screen (1.0.51): Safari on an iPad or iPhone takes a PNG only - without it the
    // shortcut was a picture of the page; Android and Chrome read the manifest.
    $portal = strpos((string) ($_SERVER['SCRIPT_NAME'] ?? ''), '/admin/') === false;
    echo '<link rel="apple-touch-icon" sizes="180x180" href="' . h($base) . 'assets/icon-180.png">' . "\n";
    echo '<link rel="icon" type="image/png" sizes="192x192" href="' . h($base) . 'assets/icon-192.png">' . "\n";
    echo '<link rel="manifest" href="' . h($base) . 'assets/app-' . ($portal ? 'portal' : 'admin')
       . '.webmanifest">' . "\n";
    echo '<meta name="apple-mobile-web-app-title" content="acme">' . "\n";
    echo '<meta name="apple-mobile-web-app-capable" content="yes">' . "\n";
    echo '<meta name="mobile-web-app-capable" content="yes">' . "\n";
    echo '<meta name="apple-mobile-web-app-status-bar-style" content="black">' . "\n";
    if (!$spectro) {
        echo '<meta name="theme-color" content="#161b22">' . "\n";
    } else {
        // the browser's chrome in the colour of a Spectro card, light and dark
        $chrome = ['dark' => '#1c2024', 'light' => '#f6f9fb'];
        if (($look['theme'] ?? '') === 'system') {
            foreach ($chrome as $scheme => $hex) {
                echo '<meta name="theme-color" media="(prefers-color-scheme: ' . $scheme . ')" content="'
                   . $hex . '">' . "\n";
            }
        } else {
            echo '<meta name="theme-color" content="' . $chrome[($look['theme'] ?? '') === 'light' ? 'light' : 'dark']
               . '">' . "\n";
        }
    }
    if ($load) {
        echo '<script nonce="' . h($nonce) . '" src="?api=lang&amp;code=' . h(rawurlencode($lang))
           . '&amp;v=' . (int) ($langs[$lang]['mtime'] ?? 0) . '"></script>' . "\n";
    }
    echo '<script nonce="' . h($nonce) . '">window.ACME_LANGS = '
       . json_encode(acme_lang_list(), JSON_UNESCAPED_UNICODE | JSON_HEX_TAG | JSON_HEX_AMP)
       . '; window.ACME_LANG = ' . json_encode($lang) . ";</script>\n";
    echo '<script nonce="' . h($nonce) . '" src="' . h($base) . 'assets/i18n.js?v=' . h($v)
       . '"></script>' . "\n";
    if ($spectro) {
        echo '<link rel="stylesheet" nonce="' . h($nonce) . '" href="'
           . h(acme_css('theme.css', 'spectro', $base)) . '">' . "\n";
    }
    echo '<link rel="stylesheet" nonce="' . h($nonce) . '" href="'
       . h(acme_css('acme.css', $look['look'] ?? 'classic', $base)) . '">' . "\n";
    // what the scripts load later (the portal's need()) and the Appearance pane read
    echo '<script nonce="' . h($nonce) . '">window.ACME_LOOK = '
       . json_encode(['look' => $look['look'] ?? 'classic', 'theme' => $look['theme'] ?? 'dark']) . ";</script>\n";
}
