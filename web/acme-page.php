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
const ACME_VERSION = '1.0.164';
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

/** The colour scheme a page is drawn in: "dark" (the default), "light", or "system" (the
    device's own choice) - the person's own choice, then this browser's cookie. */
function acme_theme_pick(?array $me): string
{
    $want = '';
    if ($me && isset($me['prefs']) && is_array($me['prefs'])) {
        $want = (string) ($me['prefs']['theme'] ?? '');
    }
    if ($want === '') {
        $want = (string) ($_COOKIE['acme_theme'] ?? '');
    }
    return in_array($want, ['dark', 'light', 'system'], true) ? $want : 'dark';
}

/** Keep the browser's cookie in step with a signed-in person's choice, so that the pages drawn
    before anybody signs in (and the portal) come in the same scheme. */
function acme_theme_remember(?array $me, string $theme): void
{
    if ($me && ($_COOKIE['acme_theme'] ?? '') !== $theme) {
        setcookie('acme_theme', $theme, ['expires' => time() + 365 * 86400, 'path' => '/',
                  'secure' => acme_https(), 'httponly' => false, 'samesite' => 'Strict']);
    }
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

/** The head of a page: the language, the words-swapper, the style (theme.css's tokens first,
    then acme.css); $theme is acme_theme_pick()'s, for the browser's own chrome. */
function acme_head(string $title, string $lang, bool $load, string $nonce, string $base,
                   string $theme = 'dark'): void
{
    $langs = acme_langs();
    $v = ACME_VERSION . '-' . (int) @filemtime(__DIR__ . '/assets/acme.css')
       . '-' . (int) @filemtime(__DIR__ . '/assets/theme.css')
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
    // the browser's chrome in the colour of a card (theme.css's --surface-main, light and dark)
    $chrome = ['dark' => '#1c2024', 'light' => '#f6f9fb'];
    if ($theme === 'system') {
        foreach ($chrome as $scheme => $hex) {
            echo '<meta name="theme-color" media="(prefers-color-scheme: ' . $scheme . ')" content="'
               . $hex . '">' . "\n";
        }
    } else {
        echo '<meta name="theme-color" content="' . $chrome[$theme === 'light' ? 'light' : 'dark'] . '">' . "\n";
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
    echo '<link rel="stylesheet" nonce="' . h($nonce) . '" href="' . h($base) . 'assets/theme.css?v='
       . h($v) . '">' . "\n";
    echo '<link rel="stylesheet" nonce="' . h($nonce) . '" href="' . h($base) . 'assets/acme.css?v='
       . h($v) . '">' . "\n";
}
