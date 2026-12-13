<?php
/*
  IT Booster IPTV - channel storage API
  GET  channels.php                  -> everyone gets the channel list (JSON)
  POST channels.php                  -> admin saves the list (header X-Admin-Password)
  POST channels.php?action=login     -> checks admin password
  POST channels.php?action=changepw  -> body {"new":"..."} , header X-Admin-Password = old password
*/
header('Content-Type: application/json; charset=utf-8');
header('Access-Control-Allow-Origin: *');
header('Access-Control-Allow-Headers: Content-Type, X-Admin-Password');
header('Access-Control-Allow-Methods: GET, POST, OPTIONS');
header('Cache-Control: no-store');

$ADMIN_PASSWORD = 'it@123';   // first-time default. After you change it in Settings, the new one is stored (hashed) in admin.json
$FILE    = __DIR__ . '/channels.json';
$PW_FILE = __DIR__ . '/admin.json';

function pw_ok($pw) {
    global $ADMIN_PASSWORD, $PW_FILE;
    if (file_exists($PW_FILE)) {
        $d = json_decode(file_get_contents($PW_FILE), true);
        if (!empty($d['hash'])) return password_verify($pw, $d['hash']);
    }
    return hash_equals($ADMIN_PASSWORD, $pw);
}
function fail($code, $msg) { http_response_code($code); echo json_encode(['error' => $msg]); exit; }

$method = $_SERVER['REQUEST_METHOD'];
$action = $_GET['action'] ?? '';
$raw    = file_get_contents('php://input');
$body   = json_decode($raw, true);
$pw     = $_SERVER['HTTP_X_ADMIN_PASSWORD'] ?? '';
if ($pw === '' && is_array($body)) $pw = (string)($body['pw'] ?? ($body['old'] ?? ''));

if ($method === 'OPTIONS') { http_response_code(204); exit; }

if ($method === 'GET' && $action === 'info') {
    echo json_encode(['version' => 3, 'admin_json' => file_exists($PW_FILE), 'writable' => is_writable(__DIR__)]);
    exit;
}

if ($method === 'GET') {
    echo file_exists($FILE) ? file_get_contents($FILE) : '[]';
    exit;
}

if ($method !== 'POST') fail(405, 'method not allowed');
if (!pw_ok($pw)) { usleep(500000); fail(403, 'forbidden'); }

if ($action === 'login') { echo json_encode(['ok' => true]); exit; }

if ($action === 'changepw') {
    $new  = (string)($body['new'] ?? '');
    if (strlen($new) < 6) fail(400, 'password too short');
    $ok = file_put_contents($PW_FILE, json_encode(['hash' => password_hash($new, PASSWORD_DEFAULT)]), LOCK_EX);
    if ($ok === false) fail(500, 'cannot write admin.json (check folder permission)');
    echo json_encode(['ok' => true]); exit;
}

if (!is_array($body) || !isset($body['channels']) || !is_array($body['channels'])) fail(400, 'bad request');

$clean = [];
foreach ($body['channels'] as $c) {
    $name = trim((string)($c['name'] ?? ''));
    $url  = trim((string)($c['url'] ?? ''));
    $logo = trim((string)($c['logo'] ?? ''));
    if ($name === '' || !preg_match('#^https?://#i', $url)) continue;
    if ($logo !== '' && !preg_match('#^https?://#i', $logo)) $logo = '';
    $clean[] = ['name' => mb_substr($name, 0, 100), 'url' => $url, 'logo' => $logo];
}
$ok = file_put_contents($FILE, json_encode($clean, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES), LOCK_EX);
if ($ok === false) fail(500, 'cannot write channels.json (check folder permission)');
echo json_encode(['ok' => true, 'count' => count($clean)]);
