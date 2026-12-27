<?php
/* agent-dl.php - the acme-agent package fetched on the server itself (1.0.200).
   nginx sends /agent-dl/<file>?t=<link> here. The link is made on acme's page ("Copy for the
   server": a curl or PowerShell line), signed by acme and good for an hour; the daemon checks
   it (GET /api/agents/package-file) and gives the package of this version - nothing else.
   The link's secret is never logged (nginx: access_log off, error_log /dev/null). */
declare(strict_types=1);
require_once __DIR__ . '/acme-api.php';

function dl_say(int $code, string $words): void
{
    http_response_code($code);
    header('Content-Type: text/plain; charset=utf-8');
    header('Cache-Control: no-store');
    echo $words, "\n";
    exit;
}

$path = (string) parse_url((string) ($_SERVER['REQUEST_URI'] ?? ''), PHP_URL_PATH);

/* 1.0.283: acme as a package source of DSM's Package Center - /agent-dl/syno/KEY (the
   catalogue DSM asks for, GET or POST) and /agent-dl/syno/KEY/FILE (the .spk, its icon). */
if (preg_match('#^/agent-dl/syno/([0-9a-f]{32,64})(?:/(acme-agent-\d+\.\d+\.\d+-synology\.spk|icon_(?:72|256)\.png))?/?$#', $path, $sm)) {
    $method = (string) ($_SERVER['REQUEST_METHOD'] ?? 'GET');
    if (!in_array($method, ['GET', 'HEAD', 'POST'], true)) {
        header('Allow: GET, HEAD, POST');
        dl_say(405, 'only GET or POST');
    }
    if (!isset($sm[2]) || $sm[2] === '') {
        $host = (string) ($_SERVER['HTTP_HOST'] ?? '');
        if (!preg_match('/^[A-Za-z0-9.\-]+(:\d{1,5})?$/', $host)) {
            dl_say(400, 'no host');
        }
        [$status, $body] = acme_call('/api/agents/syno-source-index?k=' . rawurlencode($sm[1])
                                     . '&base=' . rawurlencode('https://' . $host), 'GET', null, 60.0);
        if ($status !== 200) {
            dl_say($status === 404 ? 404 : 503, $status === 404 ? 'not found' : 'not available just now');
        }
        http_response_code(200);
        header('Content-Type: application/json; charset=utf-8');
        header('Cache-Control: no-store');
        echo (string) $body;
        exit;
    }
    [$status, $body] = acme_call('/api/agents/syno-source-file?k=' . rawurlencode($sm[1]) . '&name='
                                 . rawurlencode($sm[2]), 'GET', null, 60.0);
    $got = json_decode((string) $body, true);
    if ($status !== 200 || !is_array($got) || !isset($got['data_b64'])) {
        dl_say($status === 404 ? 404 : 503, $status === 404 ? 'not found' : 'not available just now');
    }
    $data = base64_decode((string) $got['data_b64'], true);
    if ($data === false) {
        dl_say(503, 'not available just now');
    }
    header('Content-Type: ' . ((string) ($got['mime'] ?? '') ?: 'application/octet-stream'));
    if (str_ends_with($sm[2], '.spk')) {
        header('Content-Disposition: attachment; filename="' . $sm[2] . '"');
    }
    header('Content-Length: ' . strlen($data));
    header('Cache-Control: no-store');
    header('X-Content-Type-Options: nosniff');
    if ($method !== 'HEAD') {
        echo $data;
    }
    exit;
}

if (!in_array((string) ($_SERVER['REQUEST_METHOD'] ?? 'GET'), ['GET', 'HEAD'], true)) {
    header('Allow: GET, HEAD');
    dl_say(405, 'only GET');
}
if (!preg_match('#^/agent-dl/(acme-agent-\d+\.\d+\.\d+(?:-windows-x64\.msi|-synology\.spk|\.tar\.gz))$#', $path, $m)) {
    dl_say(404, 'not found');
}
$t = (string) ($_GET['t'] ?? '');
if (!preg_match('/^\d{9,11}\.[0-9a-f]{40}$/', $t)) {
    dl_say(403, 'the link is not whole - copy it again on acme\'s page');
}
[$status, $body] = acme_call('/api/agents/package-file?name=' . rawurlencode($m[1]) . '&t=' . rawurlencode($t),
                             'GET', null, 60.0);
$got = json_decode((string) $body, true);
if ($status !== 200 || !is_array($got) || !isset($got['data_b64'])) {
    $why = is_array($got) ? (string) ($got['error'] ?? '') : '';
    dl_say(in_array($status, [403, 404, 429], true) ? $status : 503, $why !== '' ? $why : 'not available just now');
}
$data = base64_decode((string) $got['data_b64'], true);
if ($data === false) {
    dl_say(503, 'not available just now');
}
header('Content-Type: ' . ((string) ($got['mime'] ?? '') ?: 'application/octet-stream'));
header('Content-Disposition: attachment; filename="' . $m[1] . '"');
header('Content-Length: ' . strlen($data));
header('Cache-Control: no-store');
header('X-Content-Type-Options: nosniff');
if (($_SERVER['REQUEST_METHOD'] ?? 'GET') !== 'HEAD') {
    echo $data;
}
