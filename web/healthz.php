<?php
/* healthz.php - what a load balancer asks: is this node able to answer?
   200 and "ok" when the daemon answers and its database opens; 503 and why
   otherwise. Nothing else is said, so it may be asked by anybody (1.0.13) -
   not the node's name either (1.0.101): words only. */
declare(strict_types=1);
require_once __DIR__ . '/acme-api.php';
header('Content-Type: text/plain; charset=utf-8');
header('Cache-Control: no-store');
/* Root upgrading this node (1.0.120, its file beside the pages): said after the words of each
   503 - never instead of them, and never another status. What starts the line ("down",
   "maintenance") is what the balancers' matches, split_peer_says and the monitors read, and
   what keepalived decides is the VIP check's (/run/acme/vip-state), not this. No version,
   no name: anybody may ask. */
$upgrading = function_exists('acme_upgrading') && is_array($u = acme_upgrading(false))
    && $u['state'] === 'running';
if (acme_token() === null) {
    // Said as it is (1.0.36): the daemon may well be up; it is the pages
    // that cannot reach it.
    http_response_code(503);
    echo "down: the pages cannot read the daemon's API token"
        . ($upgrading ? ' (maintenance: being upgraded)' : '') . "\n";
    exit;
}
// What is asked (1.0.47): web (the default - the pages: nginx, PHP, the
// daemon, the database) or all (that, and replication running - for
// monitoring, not for a balancer: one node cannot fix the other's), or dns
// (the pages, and acme's own DNS server listening here - for a balancer in
// front of port 53). Anything else is web.
$check = (string) ($_GET['check'] ?? 'web');
if (!in_array($check, ['web', 'all', 'dns'], true)) {
    $check = 'web';
}
$got = acme_get('/api/health' . ($check === 'web' ? '' : '?check=' . $check), 3.0);
if (!is_array($got) || empty($got['ok'])) {
    http_response_code(503);
    echo 'down: the daemon is not answering' . ($upgrading ? ' (maintenance: being upgraded)' : '') . "\n";
    exit;
}
if (isset($got['database']['ok']) && !$got['database']['ok']) {
    http_response_code(503);
    echo "down: the database does not open\n";
    exit;
}
if (!empty($got['maintenance'])) {
    // Taken out by hand or for an upgrade (1.0.37): the balancer sends
    // nobody here until it is back.
    http_response_code(503);
    echo 'maintenance' . ($upgrading ? ': being upgraded' : '') . "\n";
    exit;
}
if ($check === 'all' && isset($got['replication']) && empty($got['replication']['ok'])) {
    http_response_code(503);
    echo 'degraded: replication ' . (!empty($got['replication']['lost']) ? 'lost' : 'not running')
        . "\n";
    exit;
}
if ($check === 'all' && isset($got['snapshot']) && empty($got['snapshot']['ok'])) {
    http_response_code(503);
    echo 'degraded: ' . (!empty($got['snapshot']['self']) ? 'this node went back to an older copy of its disk'
                                                         : 'the other node went back to an older copy of its disk') . "\n";
    exit;
}
if ($check === 'dns' && empty($got['dns']['ok'])) {
    http_response_code(503);
    echo 'down: the DNS server is ' . (empty($got['dns']['on']) ? 'switched off' : 'not listening')
        . "\n";
    exit;
}
// "ok " and a word, as a balancer's match on "^ok " wants - never the node's name (1.0.101).
echo "ok up\n";
