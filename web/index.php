<?php
/**
 * index.php — the certificate portal of acme (certificates kept, renewed and
 * put in place by themselves).
 *
 * Signed in with their directory name and password, somebody sees what the
 * portal offers them - drawn by portal.js and what is plugged into it
 * (assets/certs-portal.js, when it is there). Nothing is decided here: every
 * answer comes from the acme daemon, and this page holds nothing but a cookie
 * the browser cannot read.
 */
declare(strict_types=1);

define('ACME_COOKIE', 'acme_portal');
define('ACME_COOKIE_PATH', '/');
require_once __DIR__ . '/acme-page.php';
require_once __DIR__ . '/acme-api.php';
require_once __DIR__ . '/acme-art.php';

/* The certificate's own port (1.0.100): the sign-in with a certificate, nothing else. */
if (($_SERVER['ACME_CERT_PORT'] ?? '') === '1') {
    acme_cert_port('portal');
    exit;
}

/* ---- signed in by the load balancer or WAF in front (otp 1.0.239) ----------
   Off unless switched on in the administration: then /api/portal/info names the header the
   balancer puts the name it signed in into. The name, the key it sends with it, and the
   address of the machine the request really came from (nginx's $realip_remote_addr, as
   ACME_PEER - never the client's address from X-Forwarded-For) go to the daemon, which decides. */
define('ACME_SSO_HOLD', 'acme_sso_off');

function acme_sso_hold(bool $on): void
{
    setcookie(ACME_SSO_HOLD, $on ? '1' : '', [
        'expires'  => $on ? 0 : time() - 3600,
        'path'     => ACME_COOKIE_PATH,
        'secure'   => acme_https(),
        'httponly' => true,
        'samesite' => 'Lax',
    ]);
    if ($on) {
        $_COOKIE[ACME_SSO_HOLD] = '1';
    } else {
        unset($_COOKIE[ACME_SSO_HOLD]);
    }
}

/** Signed in by the balancer, when it sent who: '' when nothing was to be done or it went
    well, the words of the refusal otherwise. */
function acme_sso_sign_in(array $info): string
{
    $sso = $info['sso'] ?? null;
    if (!is_array($sso) || empty($info['on']) || !empty($_COOKIE[ACME_SSO_HOLD])) {
        return '';
    }
    $head = (string) ($sso['header'] ?? '');
    if (!preg_match('/^[A-Za-z][A-Za-z0-9-]{0,63}$/', $head)) {
        return '';
    }
    $who = (string) ($_SERVER['HTTP_' . strtoupper(str_replace('-', '_', $head))] ?? '');
    if ($who === '') {
        return '';
    }
    $extra = [];
    $peer = preg_replace('/[^0-9a-fA-F:.]/', '', (string) ($_SERVER['ACME_PEER'] ?? ''));
    if ($peer !== '') {
        $extra[] = 'X-Acme-Peer: ' . substr($peer, 0, 64);
    }
    [$status, $body] = acme_call('/api/portal/sso', 'POST', [
        'name' => substr($who, 0, 300),
        'key'  => substr((string) ($_SERVER['HTTP_X_ACME_SSO_KEY'] ?? ''), 0, 300),
        'lang' => preg_replace('/[^a-z]/', '', (string) ($_COOKIE['acme_lang'] ?? '')),
    ], 60.0, $extra);
    if ($status === 0) {
        return 'the server is not answering - try again in a while';
    }
    $data = json_decode($body, true);
    if ($status === 200 && is_array($data)) {
        if (!empty($data['token'])) {
            acme_set_session((string) $data['token']);
        }
        return '';
    }
    if (($status === 401 || $status === 403) && !(is_array($data) && !empty($data['untrusted']))) {
        // Not this person's any more: whoever was signed in here before is not shown. Not when
        // the header itself was not taken (hunt Rt6: not from a balancer named, or without its
        // key) - it says nothing of who is here, and a password's sign-in was ended at once.
        acme_clear_session();
    }
    return is_array($data) && !empty($data['error']) ? (string) $data['error']
        : 'the sign-in through the load balancer was not taken here';
}

if (isset($_GET['api'])) {
    $what = (string) $_GET['api'];
    $post = $_SERVER['REQUEST_METHOD'] === 'POST';
    // the reads from another page refused, as the admin pages' (1.0.52)
    if (!$post) {
        $gf = (string) ($_SERVER['HTTP_SEC_FETCH_SITE'] ?? '');
        if ($gf !== '' && $gf !== 'same-origin' && $gf !== 'none') {
            http_response_code(403);
            header('Content-Type: application/json; charset=utf-8');
            echo json_encode(['ok' => false, 'error' => 'that request did not come from this page']);
            exit;
        }
    }
    if ($what === 'lang' && !$post) {
        acme_serve_lang();
    }
    if ($what === 'logo' && !$post) {
        acme_serve_logo();
    }
    if ($post) {
        acme_guard_post();
    }
    if ($what === 'login' && $post) {
        header('Content-Type: application/json; charset=utf-8');
        header('Cache-Control: no-store');
        $sent = sent_body();
        [$status, $body] = acme_call('/api/portal/login', 'POST', [
            'name'     => (string) ($sent['name'] ?? ''),
            'password' => (string) ($sent['password'] ?? ''),
            'lang'     => (string) ($sent['lang'] ?? ''),
        ], 30.0);
        if ($status === 0) {
            http_response_code(503);
            echo json_encode(['ok' => false, 'error' => 'the server is not answering - try again in a while']);
            exit;
        }
        $data = json_decode($body, true);
        if ($status === 200 && is_array($data) && !empty($data['token'])) {
            acme_set_session((string) $data['token']);
            unset($data['token']);
            echo json_encode($data);
            exit;
        }
        http_response_code($status === 200 ? 400 : $status);
        echo json_encode(is_array($data) ? $data : ['ok' => false, 'error' => 'sign-in failed']);
        exit;
    }
    if ($what === 'cert-nonce' && $post) {
        /* Signing in with a certificate (1.0.100): the nonce, and the port's address with it. */
        $i = acme_get('/api/portal/info', 5.0);
        acme_cert_nonce('portal', is_array($i['certlogin'] ?? null) ? $i['certlogin'] : []);
        exit;
    }
    if ($what === 'kerberos-login' && $post) {
        /* Signing in with Windows (Kerberos, 1.0.99): the portal's own switch - 404 while off,
           401 Negotiate without a ticket, 403 for every refusal. */
        acme_kerberos_relay('/api/portal/kerberos');
        exit;
    }
    if (($what === 'mfa' || $what === 'gate') && $post) {
        /* The second step of an account of acme's own (portal_local), as the
           administration's: given, the daemon hands a new sign-in - its cookie
           set here, the token never shown to the page. The portal's one-time code
           the same (1.0.101): typed, a new sign-in too. */
        header('Content-Type: application/json; charset=utf-8');
        header('Cache-Control: no-store');
        [$status, $body] = acme_call($what === 'mfa' ? '/api/portal/mfa' : '/api/portal/gate',
                                     'POST', sent_json(), 90.0);
        if ($status === 0) {
            http_response_code(503);
            echo json_encode(['ok' => false, 'error' => 'the server is not answering - try again in a while']);
            exit;
        }
        $data = json_decode($body, true);
        if (is_array($data) && !empty($data['token'])) {
            if ($status === 200) {
                acme_set_session((string) $data['token']);
            }
            unset($data['token']);
            $body = json_encode($data);
        }
        http_response_code($status);
        echo $body;
        exit;
    }
    if ($what === 'logout' && $post) {
        $sent = sent_body();
        acme_call('/api/portal/logout', 'POST', [], 10.0);
        acme_clear_session();
        header('Content-Type: application/json; charset=utf-8');
        /* Signed in by the balancer (otp 1.0.239): its own sign-out next, or - with none set - no
           sign-in by it again until asked, or Sign out would sign the person straight back in. */
        $go = '';
        if (!empty($sent['sso'])) {
            $inf = acme_get('/api/portal/info', 5.0);
            $go = is_array($inf) && is_array($inf['sso'] ?? null) ? (string) ($inf['sso']['logout'] ?? '') : '';
            if ($go === '') {
                acme_sso_hold(true);
            }
        }
        echo json_encode(['ok' => true, 'go' => $go]);
        exit;
    }
    $reads = ['me' => '/api/portal/me', 'info' => '/api/portal/info', 'certs' => '/api/portal/certs',
              'mfa' => '/api/portal/mfa',
              /* the expiry calendar of their certificates (1.0.140) */
              'calendar' => '/api/portal/calendar'];
    $writes = ['cert-download' => '/api/portal/cert_download', 'cert-request' => '/api/portal/cert_request',
               'password' => '/api/portal/password', 'cert-renew' => '/api/portal/cert_renew',
               'cert-auto' => '/api/portal/cert_auto', 'cert-revoke' => '/api/portal/cert_revoke',
               'cert-approve' => '/api/portal/cert_approve', 'csr-decode' => '/api/portal/csr_decode',
               'cert-csr' => '/api/portal/cert_csr',
               /* Key and CSR, Show a certificate (1.0.170): nothing kept */
               'csrgen' => '/api/portal/csrgen', 'inspect' => '/api/portal/inspect',
               'inspect-online' => '/api/portal/inspect_online', 'tlsscan' => '/api/portal/tlsscan',
               'domaininfo' => '/api/portal/domaininfo', 'convert' => '/api/portal/convert',
               // The one-time code at every sign-in (1.0.40, as otp 1.0.228) - typed, above.
               'gate_again' => '/api/portal/gate/again',
               // The check of the card that could not be made (1.0.113).
               'cert-lost' => '/api/certlogin/lost'];
    /* The team workspace (1.0.125, docs/certificate-portal.md "Teams"): each route by its
       name, the daemon checks the person's capabilities on the team. A body of 256 KB at most
       (a device's settings, an agent's policy design). */
    $team_writes = ['action-approve' => 'action_approve', 'cert-delete' => 'cert_delete',
                    'device-save' => 'device_save', 'device-delete' => 'device_delete',
                    'device-test' => 'device_test', 'agent-code' => 'agent_code',
                    'enroll-code' => 'enroll_code', 'enroll-revoke' => 'enroll_revoke',
                    'agent-confirm' => 'agent_confirm', 'agent-refuse' => 'agent_refuse',
                    'agent-design' => 'agent_design', 'agent-update' => 'agent_update',
                    'deploy-save' => 'deploy_save', 'deploy-delete' => 'deploy_delete',
                    'deploy-run' => 'deploy_run', 'deploy-dry-run' => 'deploy_dry_run',
                    'member-save' => 'member_save', 'member-delete' => 'member_delete',
                    'team-save' => 'team_save', 'team-delete' => 'team_delete',
                    /* the team's tests (1.0.128) */
                    'test-save' => 'test_save', 'test-delete' => 'test_delete',
                    'test-run' => 'test_run',
                    /* governance (1.0.138): temporary roles, access reviews */
                    'elevate' => 'elevate', 'elevate-decide' => 'elevate_decide',
                    'elevate-end' => 'elevate_end', 'review-open' => 'review_open',
                    'review-answer' => 'review_answer'];
    /* GET: the arguments each takes, nothing else passed on (each 200 characters at most). */
    $team_reads = ['teams' => [], 'inbox' => [], 'timeline' => ['id'],
                   /* the requests asked for on the portal, with their jobs (1.0.169) */
                   'request-history' => ['team'],
                   'devices' => ['team', 'below', 'q'], 'device' => ['id'], 'kinds' => ['team'],
                   'agents-waiting' => ['team', 'below'], 'agent' => ['id'],
                   'agent-builder' => ['id'], 'agent-discover' => ['id', 'cached', 'kind'],
                   'deploys' => ['team', 'below'],
                   'members' => ['team'], 'dir-search' => ['q', 'kind'],
                   'activity' => ['team', 'page', 'per', 'below'],
                   'tests' => ['team', 'below', 'q'], 'test' => ['id'], 'test-kinds' => ['team'],
                   'policy-catalog' => ['team'],
                   /* governance (1.0.138) */
                   'health' => ['team'], 'elevations' => [], 'reviews' => ['team'],
                   'whomay' => ['team'], 'view-as' => []];
    if ($post && isset($team_writes[$what])) {
        if ((int) ($_SERVER['CONTENT_LENGTH'] ?? 0) > 256 * 1024) {
            http_response_code(413);
            header('Content-Type: application/json; charset=utf-8');
            echo json_encode(['ok' => false, 'error' => 'that is too much to send here']);
            exit;
        }
        acme_relay('/api/portal/' . $team_writes[$what], 'POST', sent_json(), 120.0);
        exit;
    }
    $team_query = function (array $keys): string {
        $q = [];
        foreach ($keys as $k) {
            if (isset($_GET[$k]) && is_string($_GET[$k]) && $_GET[$k] !== '') {
                $q[$k] = substr($_GET[$k], 0, 200);
            }
        }
        return $q ? '?' . http_build_query($q) : '';
    };
    if (!$post && isset($team_reads[$what])) {
        /* a discovery through an agent waits for the agent (agent_discover.TIMEOUT) */
        acme_relay('/api/portal/' . str_replace('-', '_', $what) . $team_query($team_reads[$what]),
                   'GET', null, $what === 'agent-discover' ? 240.0 : 60.0);
        exit;
    }
    if (!$post && $what === 'certs') {
        /* Their certificates - one page of them, searched on the server, when asked so. */
        acme_relay('/api/portal/certs' . $team_query(['team', 'below', 'q', 'state', 'page', 'per']),
                   'GET', null, 30.0);
        exit;
    }
    if (!$post && $what === 'calendar-ics') {
        /* their certificates as an iCalendar file, in the page's language (1.0.140) */
        acme_relay('/api/portal/calendar_ics' . $team_query(['lang', 'tz']), 'GET', null, 30.0);
        exit;
    }
    if ($post && isset($writes[$what])) {
        acme_relay($writes[$what], 'POST', sent_json(), 120.0);
        exit;
    }
    if (!$post && $what === 'cert-job') {
        /* One job of one of their certificates - the daemon checks it is theirs. */
        acme_relay('/api/portal/cert_job?' . http_build_query(['id' => (int) ($_GET['id'] ?? 0)]), 'GET', null, 30.0);
        exit;
    }
    if (!$post && isset($reads[$what])) {
        acme_relay($reads[$what], 'GET', null, 30.0);
        exit;
    }
    http_response_code(404);
    header('Content-Type: application/json');
    echo json_encode(['ok' => false, 'error' => 'unknown endpoint']);
    exit;
}

/* ---- the portal as a member, read-only (1.0.138, docs/teams.md "View as") --------
   A full administrator's one-time link (/?viewas=CODE, 2 minutes, once): the daemon checks it
   and hands a sign-in of the portal as that member - its cookie set here, then the page. */
if (isset($_GET['viewas']) && is_string($_GET['viewas'])
        && preg_match('/^[A-Za-z0-9_-]{16,100}$/', $_GET['viewas']) === 1) {
    [$va_status, $va_body] = acme_call('/api/portal/view_as_enter', 'POST',
                                       ['code' => $_GET['viewas']], 30.0);
    $va = json_decode($va_body, true);
    if ($va_status === 200 && is_array($va) && !empty($va['token'])) {
        acme_set_session((string) $va['token']);
    }
    header('Location: /', true, 303);
    exit;
}

/* ---- the page ------------------------------------------------------------ */
$info  = acme_get('/api/portal/info', 5.0);
$alive = is_array($info);
// Sign in through the balancer again, after Sign out held it (otp 1.0.239).
$sso_from = (string) ($_SERVER['HTTP_SEC_FETCH_SITE'] ?? '');
// only from this page (1.0.52): a link of another site undid a Sign out
if (isset($_GET['sso']) && in_array($sso_from, ['', 'same-origin', 'same-site', 'none'], true)) {
    acme_sso_hold(false);
    header('Location: /', true, 303);
    exit;
}
$sso_said = $alive ? acme_sso_sign_in($info) : '';
$me    = null;
$mfa   = '';
if ($alive && acme_session() !== '') {
    $got = acme_get('/api/portal/me', 8.0);
    $me = is_array($got) ? ($got['me'] ?? null) : null;
    /* The password given, its second step not yet (an account of acme's own). */
    $mfa = (is_array($got) && !$me && !empty($got['mfa'])) ? (string) $got['mfa'] : '';
}
/* A sign-in that watches its card (1.0.113): the certificate's port among where the page may load
   its check's picture from (1.0.114) - only then, sent again before anything of the page is. */
if (is_array($me) && acme_card_origin($me['card'] ?? null) !== '') {
    acme_csp(acme_card_origin($me['card']));
}
// Signed in, the one-time code not typed yet (as otp 1.0.228): the sign-in page, asking for it.
$gate = (is_array($me) && !empty($me['gate'])) ? $me['gate'] : null;
if ($gate !== null) {
    $me = null;
}
$lang = acme_lang_pick(null, (string) ($info['lang'] ?? 'cs'));
$load = $lang !== 'en' && acme_lang_pack($lang) !== null;
// The look (1.0.195): this browser's (the administration keeps it in step), else the server's.
$look = acme_look_pick(null, is_array($info) ? $info : []);
$title = (string) ($info['title'] ?? '');
/* Signing in with Windows (1.0.99): the button, tried by itself, or no password at all. */
$krb = ($alive && is_array($info['kerberos'] ?? null)) ? $info['kerberos'] : [];
$krb_on = !empty($krb['on']);
$krb_only = $krb_on && !empty($krb['only']);
/* ...and with a certificate (1.0.100): the button; "no password at all" is one switch for both. */
$cl = ($alive && is_array($info['certlogin'] ?? null)) ? $info['certlogin'] : [];
$cl_on = !empty($cl['on']);
/* ...served now on some node (hunt M round 3): otherwise no way to it but a note - never the
   browser sent to a port nothing answers on. */
$cl_ready = $cl_on && (!array_key_exists('ready', $cl) || !empty($cl['ready']));
/* Gone to by itself when the page opens (1.0.100) - after Windows, when that is tried by itself too. */
$cl_auto = $cl_ready && !empty($cl['auto']);
$pw_off = ($krb_on && !empty($krb['only'])) || ($cl_on && !empty($cl['only']));
$krb_only = $krb_on && $pw_off;
// No title of the site's own: a heading of the page's own, in the page's language.
$title_ours = $title === '';
if ($title_ours) {
    $title = 'Certificates';
}
?>
<!doctype html>
<html lang="<?= h($lang) ?>" data-look="<?= h($look['look']) ?>" data-theme="<?= h($look['theme']) ?>" class="app-shell-root<?= $load ? ' i18n-wait' : '' ?>">
<head>
<?php acme_head($title, $lang, $load, $nonce, '/', $look); ?>
<?php if ($me && is_file(__DIR__ . '/assets/certs-portal.js')):
    /* The certificate manager's own pieces (names, days left, states), as the administration has them. */
    foreach (['certs.css', 'certs-portal.css', 'portal-teams.css', 'ctxmenu.css', 'calendar.css'] as $css):
        if (is_file(__DIR__ . '/assets/' . $css)): ?>
<link rel="stylesheet" nonce="<?= h($nonce) ?>" href="<?= h(acme_css($css, $look['look'])) ?>">
<?php endif; endforeach; endif; ?>
</head>
<body class="app-shell">
<div class="wrap portal">
<?php if (!$me): ?>
<div class="signin">
  <div class="signbox">
    <!-- What this is, in one picture - the one picked in the administration (1.0.71). -->
    <?= acme_art_for(is_array($info) ? ($info['art'] ?? null) : null, 'portal', $title) ?>
    <div class="card">
      <h1<?= $title_ours ? '' : ' data-no-i18n' ?>><?= h($title) ?></h1>
      <?php if ($pw_off && $krb_on && $cl_on): ?>
      <p class="lede">Sign in with Windows or a certificate to see your certificates.</p>
      <?php elseif ($pw_off && $cl_on): ?>
      <p class="lede">Sign in with a certificate to see your certificates.</p>
      <?php elseif ($krb_only): ?>
      <p class="lede">Sign in with Windows to see your certificates.</p>
      <?php else: ?>
      <p class="lede">Sign in with your name and password to see your certificates.</p>
      <?php endif; ?>
      <?php if (!$alive): ?>
        <div class="offline">The server is not answering just now. Try again in a while, or tell
          the administrator.</div>
      <?php elseif (empty($info['on'])): ?>
        <div class="offline">The portal is switched off. Ask the administrator.</div>
      <?php endif; ?>
      <?php if ($sso_said !== ''): ?>
        <div class="offline" id="sso-said"><?= h($sso_said) ?></div>
      <?php endif; ?>
      <?php if ($alive && is_array($info['sso'] ?? null) && !empty($_COOKIE[ACME_SSO_HOLD])): ?>
        <p class="note small" id="sso-again">You signed out. <a href="/?sso=1">Sign in through the company sign-in again</a>, or with your name and password below.</p>
      <?php endif; ?>
      <div id="mfa-box" data-stage="<?= h($mfa) ?>" hidden></div>
      <?php if ($pw_off): ?>
      <!-- No password at all (1.0.99, 1.0.100): no name and no password on the page at all. -->
      <form id="signin-form" hidden></form>
      <?php else: ?>
      <!-- novalidate: the page says what is missing in the page's language (portal.js) - with
           only `required` the browser's own bubble said it, in the browser's language -->
      <form id="signin-form" autocomplete="on" novalidate<?= $mfa !== '' ? ' hidden' : '' ?>>
        <input type="text" id="in-name" name="username" placeholder="name" aria-label="Name" autocomplete="username"
               autocapitalize="none" spellcheck="false" required>
        <input type="password" id="in-pass" name="password" placeholder="password" aria-label="Password"
               autocomplete="current-password" required>
        <?php if (!empty($info['hint'])): ?>
          <p class="muted small" style="margin:-4px 0 10px">Your name is written as <b class="mono" data-no-i18n><?= h($info['hint']) ?></b></p>
        <?php endif; ?>
        <button class="btn primary cmd" type="submit" id="in-go"><svg
          viewBox="0 0 24 24" width="17" height="17" fill="none" stroke="currentColor"
          stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"
          ><path d="M10 4H6a2 2 0 0 0-2 2v12a2 2 0 0 0 2 2h4"/><path d="M14 12h7"/><path
          d="M18 9l3 3-3 3"/></svg><span>Sign in</span></button>
        <div class="said" id="in-said"></div>
        <?php if ($cl_auto && $mfa === '' && $gate === null): ?>
        <!-- The certificate gone to by itself (1.0.100): this tab stays with the password. -->
        <p class="cert-pw small"><a href="?nocert" id="cert-pw">Use a password instead</a></p>
        <?php endif; ?>
      </form>
      <?php endif; ?>
      <?php if ($krb_on && $mfa === '' && $gate === null): ?>
      <div class="krb-box" id="krb-box" data-part="portal" data-auto="<?= !empty($krb['auto']) ? '1' : '0' ?>" data-only="<?= $krb_only ? '1' : '0' ?>">
        <?php if (!$krb_only): ?><div class="krb-or"><span>or</span></div><?php endif; ?>
        <button class="btn cmd<?= $krb_only ? ' primary' : '' ?>" type="button" id="krb-go"><svg
          viewBox="0 0 24 24" width="17" height="17" fill="none" stroke="currentColor" stroke-width="1.7"
          stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="4" y="4" width="7" height="7" rx="0.6"/><rect
          x="13" y="4" width="7" height="7" rx="0.6"/><rect x="4" y="13" width="7" height="7" rx="0.6"/><rect
          x="13" y="13" width="7" height="7" rx="0.6"/></svg><span>Sign in with Windows</span></button>
        <div class="said" id="krb-said"></div>
      </div>
      <?php endif; ?>
      <?php if ($cl_on && $mfa === '' && $gate === null): ?>
      <div class="krb-box cert-box" id="cert-box" data-part="portal" data-auto="<?= $cl_auto ? '1' : '0' ?>" data-only="<?= $pw_off ? '1' : '0' ?>" data-ready="<?= $cl_ready ? '1' : '0' ?>">
        <?php if (!$pw_off && !$krb_on): ?><div class="krb-or"><span>or</span></div><?php endif; ?>
        <button class="btn cmd<?= $pw_off && !$krb_on ? ' primary' : '' ?>" type="button" id="cert-go"<?= $cl_ready ? '' : ' disabled' ?>><svg
          viewBox="0 0 24 24" width="17" height="17" fill="none" stroke="currentColor" stroke-width="1.7"
          stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="5" width="18" height="14" rx="2"/><circle
          cx="8.5" cy="12" r="2"/><path d="M13 10h5M13 14h3"/></svg><span>Sign in with a certificate</span></button>
        <div class="said" id="cert-said"><?= $cl_ready ? '' : 'Signing in with a certificate is not available just now.' ?></div>
      </div>
      <?php endif; ?>
      <div style="margin-top:14px;display:flex;justify-content:space-between;align-items:center">
        <span class="muted small">acme <?= h(ACME_VERSION) ?> · <a class="muted" href="/admin/">Administration</a></span>
        <span class="langpick" id="langpick"></span>
      </div>
    </div>
    <?php if (!empty($info['help'])): ?>
    <div class="card help" id="help-card"><div id="help-text" data-help="<?= h($info['help']) ?>"></div></div>
    <?php endif; ?>
  </div>
</div>
<script nonce="<?= h($nonce) ?>" src="/assets/core.js?v=<?= h(ACME_VERSION . '-' . (int) @filemtime(__DIR__ . '/assets/core.js')) ?>"></script>
<script nonce="<?= h($nonce) ?>" src="/assets/portal.js?v=<?= h(ACME_VERSION . '-' . (int) @filemtime(__DIR__ . '/assets/portal.js')) ?>"></script>
<script nonce="<?= h($nonce) ?>">var PORTAL_GATE = <?= json_encode($gate, JSON_UNESCAPED_UNICODE | JSON_HEX_TAG | JSON_HEX_AMP) ?>;</script>
<script nonce="<?= h($nonce) ?>">portalDoor();</script>
<?php else: ?>
<header class="pt-head">
  <span class="pt-brand" aria-hidden="true"><svg viewBox="0 0 24 24" width="20" height="20" fill="none"
    stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><rect x="3.5" y="4" width="17"
    height="12" rx="2"/><path d="M7.5 8h9M7.5 11h5"/><circle cx="16" cy="16.5" r="2.6"/><path
    d="M14.4 18.6l-.9 3 2.5-1.1 2.5 1.1-.9-3"/></svg></span>
  <h1<?= $title_ours ? '' : ' data-no-i18n' ?>><?= h($title) ?></h1>
  <!-- the team switcher of the workspace (portal-teams.js, 1.0.125) -->
  <div class="pt-switch-host" id="pt-switch-host"></div>
  <div class="spacer"></div>
  <div class="btnrow">
    <span class="langpick" id="langpick"></span>
    <button type="button" class="btn small mebtn" id="mebtn" data-no-i18n><?= h(($me['display'] ?? '') ?: ($me['name'] ?? '')) ?></button>
    <button class="btn small" id="signout" data-icon="out">Sign out</button>
  </div>
</header>
<div id="portal"></div>
<div class="modal" id="modal" hidden>
  <div class="box" id="modal-box" role="dialog" aria-modal="true" aria-labelledby="modal-title">
    <div class="head"><h3 id="modal-title">…</h3>
      <button class="xbtn" id="modal-x" data-icon="close" aria-label="Close"></button></div>
    <div class="body" id="modal-body"></div>
    <div class="foot" id="modal-foot"></div>
  </div>
</div>
<div class="toast" id="toast"></div>
<script nonce="<?= h($nonce) ?>">var PORTAL_ME = <?= json_encode($me, JSON_UNESCAPED_UNICODE | JSON_HEX_TAG | JSON_HEX_AMP) ?>;</script>
<script nonce="<?= h($nonce) ?>" src="/assets/core.js?v=<?= h(ACME_VERSION . '-' . (int) @filemtime(__DIR__ . '/assets/core.js')) ?>"></script>
<script nonce="<?= h($nonce) ?>" src="/assets/portal.js?v=<?= h(ACME_VERSION . '-' . (int) @filemtime(__DIR__ . '/assets/portal.js')) ?>"></script>
<?php if (is_file(__DIR__ . '/assets/portal-teams.js')): ?>
<script nonce="<?= h($nonce) ?>" src="/assets/portal-teams.js?v=<?= h(ACME_VERSION . '-' . (int) @filemtime(__DIR__ . '/assets/portal-teams.js')) ?>"></script>
<?php endif; ?>
<?php if (is_file(__DIR__ . '/assets/certs-portal.js')): ?>
<script nonce="<?= h($nonce) ?>" src="/assets/certs-portal.js?v=<?= h(ACME_VERSION . '-' . (int) @filemtime(__DIR__ . '/assets/certs-portal.js')) ?>"></script>
<?php endif; ?>
<?php if (is_file(__DIR__ . '/assets/calendar.js')): /* the expiry calendar of their certificates (1.0.140) */ ?>
<script nonce="<?= h($nonce) ?>" src="/assets/calendar.js?v=<?= h(ACME_VERSION . '-' . (int) @filemtime(__DIR__ . '/assets/calendar.js')) ?>"></script>
<?php endif; ?>
<?php if (is_file(__DIR__ . '/assets/ctxmenu.js')): /* the right button's menu (1.0.138): copy, filter */ ?>
<script nonce="<?= h($nonce) ?>" src="/assets/ctxmenu.js?v=<?= h(ACME_VERSION . '-' . (int) @filemtime(__DIR__ . '/assets/ctxmenu.js')) ?>"></script>
<?php endif; ?>
<script nonce="<?= h($nonce) ?>">portalApp(PORTAL_ME);</script>
<?php endif; ?>
</div>
</body>
</html>
