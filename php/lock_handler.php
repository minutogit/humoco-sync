<?php
/**
 * HuMoCo Lock Channel Handler (SPEC.md Section 6, Concept Sections 5 & 6).
 * Strictly isolated from .state.php, global .lock, rebuild_index(), and media logic.
 */

const LOCK_KEY_HEADER = "<?php http_response_code(403); __halt_compiler(); ?>\n";
const LOCK_ENTRY_WIRE_LEN = 701;
const LOCK_ENTRY_ID_LEN = 693;
const LOCK_MAX_CHAIN_LEN = 64;
const LOCK_MAX_POW_BITS = 16;
const LOCK_SHA3_ABC_KAT = '3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532';

final class LockAbort extends \RuntimeException {
    public function __construct(public readonly int $status, string $msg, public readonly array $extra = []) { parent::__construct($msg); }
}
function lock_fail(int $code, string $msg, array $extra = []): never { throw new LockAbort($code, $msg, $extra); }
function lock_config_fail(string $msg): never {
    http_response_code(503);
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store');
    echo json_encode(['error' => $msg], JSON_UNESCAPED_SLASHES) . "\n";
    exit;
}
function lock_ok(int $code, mixed $data, bool $noStore = false): never {
    http_response_code($code);
    header('Content-Type: application/json; charset=utf-8');
    if ($noStore) header('Cache-Control: no-store');
    echo json_encode($data, JSON_UNESCAPED_SLASHES) . "\n";
    exit;
}
function lock_json_decode_strict(string $raw, mixed &$ok = false): mixed {
    $ok = false;
    $val = json_decode($raw, true, 128);
    if (json_last_error() !== JSON_ERROR_NONE) {
        return null;
    }
    $len = strlen($raw);
    $stack = [];
    $i = 0;
    while ($i < $len) {
        $i += strcspn($raw, "\"{}[]:,", $i);
        if ($i >= $len) {
            break;
        }
        $ch = $raw[$i];
        if ($ch === '"') {
            $j = $i + 1;
            while ($j < $len) {
                $j += strcspn($raw, '"\\', $j);
                if ($j >= $len) {
                    return null;
                }
                if ($raw[$j] === '\\') {
                    $j += 2;
                    continue;
                }
                break;
            }
            if ($j >= $len) {
                return null;
            }
            $topIdx = count($stack) - 1;
            if ($topIdx >= 0 && $stack[$topIdx]['type'] === 'obj' && $stack[$topIdx]['expectKey']) {
                try {
                    $key = json_decode(substr($raw, $i, $j - $i + 1), false, 2, JSON_THROW_ON_ERROR);
                } catch (\Throwable) {
                    return null;
                }
                if (!is_string($key) || isset($stack[$topIdx]['seen']["\0" . $key])) {
                    return null;
                }
                $stack[$topIdx]['seen']["\0" . $key] = true;
                $stack[$topIdx]['expectKey'] = false;
            }
            $i = $j + 1;
            continue;
        }
        $topIdx = count($stack) - 1;
        if ($ch === '{') {
            if (count($stack) >= 128) {
                return null;
            }
            $stack[] = ['type' => 'obj', 'expectKey' => true, 'seen' => []];
        } elseif ($ch === '[') {
            if (count($stack) >= 128) {
                return null;
            }
            $stack[] = ['type' => 'arr'];
        } elseif ($ch === '}' || $ch === ']') {
            array_pop($stack);
        } elseif ($ch === ',' && $topIdx >= 0 && $stack[$topIdx]['type'] === 'obj') {
            $stack[$topIdx]['expectKey'] = true;
        }
        $i++;
    }
    $ok = true;
    return $val;
}
function lock_cfg(array $config): array {
    if (array_key_exists('lock', $config) && !is_array($config['lock'])) {
        lock_config_fail('Configuration error: invalid configuration: lock must be an array');
    }
    $l = $config['lock'] ?? [];
    $powBaseBits = array_key_exists('pow_base_bits', $l) ? $l['pow_base_bits'] : 0;
    if (!is_int($powBaseBits) || $powBaseBits < 0 || $powBaseBits > LOCK_MAX_POW_BITS) {
        lock_config_fail('Configuration error: invalid configuration: lock.pow_base_bits must be integer 0..=' . LOCK_MAX_POW_BITS);
    }
    $ticketPowBits = array_key_exists('ticket_pow_bits', $l) ? $l['ticket_pow_bits'] : LOCK_MAX_POW_BITS;
    if (!is_int($ticketPowBits) || $ticketPowBits < 0 || $ticketPowBits > LOCK_MAX_POW_BITS) {
        lock_config_fail('Configuration error: invalid configuration: lock.ticket_pow_bits must be integer 0..=' . LOCK_MAX_POW_BITS);
    }
    return [
        'enabled' => array_key_exists('enabled', $l) ? (bool)$l['enabled'] : true,
        'max_retention_quarter' => (int)($l['max_retention_quarter'] ?? 8159),
        'max_inodes' => max(1, (int)($l['max_inodes'] ?? 50000)),
        'max_buckets' => max(1, (int)($l['max_buckets'] ?? 50000)),
        'max_entries_per_bucket' => max(1, (int)($l['max_entries_per_bucket'] ?? 1024)),
        'max_entries_per_bound_bucket' => max(1, (int)($l['max_entries_per_bound_bucket'] ?? 512)),
        'pow_base_bits' => $powBaseBits,
        'allow_pow_tickets' => !empty($l['allow_pow_tickets']),
        'ticket_pow_bits' => $ticketPowBits,
        'pre_freeze_ttl_secs' => max(1, (int)($l['pre_freeze_ttl_secs'] ?? 1800)),
        'proposal_timelock_secs' => max(0, (int)($l['proposal_timelock_secs'] ?? 259200)),
        'creator_inactivity_secs' => max(0, (int)($l['creator_inactivity_secs'] ?? 2592000)),
    ];
}
function lock_hex_bytes(mixed $val, int $bytes): ?string {
    if (!is_string($val) || strlen($val) !== $bytes * 2 || preg_match('/\A[0-9a-f]+\z/', $val) !== 1) return null;
    $raw = hex2bin($val);
    return ($raw !== false && strlen($raw) === $bytes) ? $raw : null;
}
function lock_read_bounded_body(int $maxBytes, string $tooLargeMsg = 'Payload too large'): string {
    if (isset($_SERVER['CONTENT_LENGTH']) && is_numeric($_SERVER['CONTENT_LENGTH']) && (int)$_SERVER['CONTENT_LENGTH'] > $maxBytes) {
        lock_fail(413, $tooLargeMsg);
    }
    $fh = @fopen('php://input', 'rb');
    if ($fh === false) lock_fail(500, 'Failed to read request body');
    $buf = '';
    while (!feof($fh)) {
        $rem = $maxBytes + 1 - strlen($buf);
        if ($rem <= 0) { fclose($fh); lock_fail(413, $tooLargeMsg); }
        $chunk = fread($fh, min(65536, $rem));
        if ($chunk === false) { fclose($fh); lock_fail(500, 'Failed to read request body'); }
        $buf .= $chunk;
        if (strlen($buf) > $maxBytes) { fclose($fh); lock_fail(413, $tooLargeMsg); }
    }
    fclose($fh);
    return $buf;
}
function lock_is_int_timestamp(mixed $raw): ?int {
    if (!is_string($raw)) return null;
    $t = trim($raw);
    if (preg_match('/\A-?[0-9]{1,19}\z/', $t) !== 1) return null;
    $v = filter_var($t, FILTER_VALIDATE_INT);
    return ($v === false) ? null : $v;
}
function lock_in_time_window(int $ts, int $now, int $windowSecs): bool {
    return $ts >= ($now - $windowSecs) && $ts <= ($now + $windowSecs);
}
function lock_verify_sig(string $pk32, string $sig64, string $msg): bool {
    if (strlen($pk32) !== 32 || strlen($sig64) !== 64) return false;
    try { return sodium_crypto_sign_verify_detached($sig64, $msg, $pk32); }
    catch (\Throwable) { return false; }
}
function lock_sign(string $sk64, string $msg): string { return sodium_crypto_sign_detached($msg, $sk64); }
function lock_zero_bits(string $h32): int {
    $z = 0;
    for ($i = 0; $i < 32; $i++) {
        $b = ord($h32[$i]);
        if ($b === 0) { $z += 8; continue; }
        for ($k = 7; $k >= 0; $k--) { if (($b & (1 << $k)) !== 0) break 2; $z++; }
    }
    return $z;
}
function lock_decode_quarter(int $q): ?array {
    if ($q < 0) return null;
    $year = intdiv($q, 4);
    return ($year < 2020 || $year > 9999) ? null : [$year, ($q % 4) + 1];
}
function lock_format_quarter(int $q): ?string {
    $d = lock_decode_quarter($q);
    return $d === null ? null : sprintf('%04d-Q%d', $d[0], $d[1]);
}
function lock_purge_after_secs(int $q): ?int {
    $d = lock_decode_quarter($q);
    if ($d === null) return null;
    [$y, $qn] = $d;
    $ny = ($qn === 4) ? $y + 1 : $y;
    $nm = ($qn === 4) ? 1 : ($qn * 3 + 1);
    return (new DateTimeImmutable('1970-01-01 00:00:00', new DateTimeZone('UTC')))->setDate($ny, $nm, 1)->setTime(0, 0, 0)->getTimestamp() + 30 * 86400;
}
function lock_paths(string $dataDir): array {
    $meta = $dataDir . '/.locks_meta';
    foreach ([$dataDir . '/locks', $dataDir . '/anchors', $meta, "$meta/buckets", "$meta/rotations"] as $d) {
        if (!is_dir($d) && !mkdir($d, 0755, true) && !is_dir($d)) lock_fail(500, 'Failed to create lock directory');
    }
    $ht = $meta . '/.htaccess';
    if (!file_exists($ht)) {
        @lock_atomic_write($ht, "<IfModule mod_authz_core.c>\nRequire all denied\n</IfModule>\n<IfModule !mod_authz_core.c>\nOrder allow,deny\nDeny from all\n</IfModule>\n");
    }
    return ['locks' => $dataDir . '/locks', 'anchors' => $dataDir . '/anchors', 'meta' => $meta];
}
function lock_atomic_write(string $path, string $bytes): bool {
    $dir = dirname($path);
    if (!is_dir($dir) && !mkdir($dir, 0755, true) && !is_dir($dir)) return false;
    $tmp = $dir . '/.tmp.' . basename($path) . '.' . getmypid() . '.' . bin2hex(random_bytes(4));
    $fp = @fopen($tmp, 'xb');
    if ($fp === false) return false;
    $ok = fwrite($fp, $bytes) === strlen($bytes) && fflush($fp) && fsync($fp);
    fclose($fp);
    if (!$ok || !@rename($tmp, $path)) { @unlink($tmp); return false; }
    return true;
}
function lock_write_json(string $path, mixed $data): void {
    try { $json = json_encode($data, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR); }
    catch (\Throwable) { lock_fail(500, 'Failed to encode lock JSON'); }
    if (!lock_atomic_write($path, $json)) lock_fail(500, 'Failed to persist lock JSON');
}
function lock_with_lock(string $lockDir, callable $fn): mixed {
    $start = microtime(true);
    while (!@mkdir($lockDir, 0700)) {
        clearstatcache(true, $lockDir);
        if (is_dir($lockDir)) {
            $mt = @filemtime($lockDir);
            if ($mt !== false && (time() - $mt) > 45) { @rmdir($lockDir); continue; }
        }
        if ((microtime(true) - $start) > 6.0) lock_fail(503, 'Lock busy timeout');
        usleep(random_int(1500, 12000));
    }
    try { return $fn(); } finally { @rmdir($lockDir); }
}
function lock_read_json(string $path): ?array {
    clearstatcache(true, $path);
    $raw = @file_get_contents($path);
    if ($raw === false || $raw === '') return null;
    $d = json_decode($raw, true);
    return is_array($d) ? $d : null;
}
function lock_has_existing_buckets(array $p): bool {
    if (count(glob($p['meta'] . '/buckets/*.json') ?: []) > 0) return true;
    foreach (glob($p['locks'] . '/*', GLOB_ONLYDIR) ?: [] as $qd) {
        if (count(glob($qd . '/*', GLOB_ONLYDIR) ?: []) > 0) return true;
    }
    return false;
}
function lock_bucket_count(array $p): int {
    return count(glob($p['meta'] . '/buckets/*.json') ?: []);
}

function lock_load_or_init_keys(string $dataDir): array {
    $p = lock_paths($dataDir);
    $keyPath = $dataDir . '/.lock_key.php';
    $hdrLen = strlen(LOCK_KEY_HEADER);
    $readKey = static function () use ($keyPath, $hdrLen): ?array {
        clearstatcache(true, $keyPath);
        $raw = @file_get_contents($keyPath);
        if ($raw === false || strlen($raw) !== $hdrLen + 64 || !str_starts_with($raw, LOCK_KEY_HEADER)) return null;
        $sk64 = substr($raw, $hdrLen, 64);
        $pk32 = sodium_crypto_sign_publickey_from_secretkey($sk64);
        return ['sk64' => $sk64, 'pk32' => $pk32, 'pkHex' => bin2hex($pk32)];
    };
    if (file_exists($keyPath)) return $readKey() ?? lock_fail(500, 'Corrupted .lock_key.php');
    if (lock_has_existing_buckets($p)) lock_fail(500, 'Anti-amnesia halt: lock buckets exist without .lock_key.php');
    $kp = sodium_crypto_sign_keypair();
    $payload = LOCK_KEY_HEADER . sodium_crypto_sign_secretkey($kp);
    $tmp = $dataDir . '/.tmp.lockkey.' . getmypid() . '.' . bin2hex(random_bytes(4));
    $fp = @fopen($tmp, 'xb');
    if ($fp === false) lock_fail(500, 'Failed to allocate .lock_key.php');
    $wrote = fwrite($fp, $payload) === strlen($payload) && fflush($fp) && fsync($fp);
    fclose($fp);
    if (!$wrote) { @unlink($tmp); lock_fail(500, 'Failed to flush .lock_key.php'); }
    $linked = @link($tmp, $keyPath);
    if (!$linked) {
        clearstatcache(true, $tmp);
        $st = @stat($tmp);
        if (is_array($st) && (($st['nlink'] ?? 0) >= 2)) $linked = true;
    }
    @unlink($tmp);
    return $readKey() ?? lock_fail(500, 'Failed to read initialized .lock_key.php');
}

function lock_used_inodes_get(array $p): int {
    $raw = @file_get_contents($p['meta'] . '/used_inodes.txt');
    return ($raw !== false && is_numeric(trim($raw))) ? max(0, (int)trim($raw)) : 0;
}

function lock_used_inodes_add(array $p, int $delta): int {
    if ($delta === 0) return lock_used_inodes_get($p);
    return lock_with_lock($p['meta'] . '/.inodes.lockdir', static function () use ($p, $delta): int {
        $next = max(0, lock_used_inodes_get($p) + $delta);
        if (!lock_atomic_write($p['meta'] . '/used_inodes.txt', (string)$next)) lock_fail(500, 'Failed to persist lock inode counter');
        return $next;
    });
}

function lock_rate_limit_ip_key(string $rawIp): string {
    $packed = @inet_pton($rawIp);
    if ($packed === false || strlen($packed) !== 16) {
        return $rawIp;
    }
    if (substr($packed, 0, 12) === "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff") {
        $v4 = @inet_ntop(substr($packed, 12, 4));
        return $v4 !== false ? $v4 : $rawIp;
    }
    if ($packed === "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01") {
        return '::1';
    }
    $masked = @inet_ntop(substr($packed, 0, 8) . str_repeat("\0", 8));
    return $masked !== false ? $masked : $rawIp;
}

function lock_ip_ratelimit_allow(array $p, bool $disable): bool {
    if ($disable) return true;
    $pepFile = $p['meta'] . '/pepper.bin';
    $rlFile = $p['meta'] . '/ratelimit.bin.php';
    return lock_with_lock($p['meta'] . '/.rl.lockdir', static function () use ($pepFile, $rlFile): bool {
        $pep = @file_get_contents($pepFile);
        if ($pep === false || strlen($pep) !== 16) { $pep = random_bytes(16); lock_atomic_write($pepFile, $pep); }
        $fp = @fopen($rlFile, 'c+b');
        if ($fp === false) return true;
        if ((fstat($fp)['size'] ?? 0) < 65564) { fseek($fp, 0); fwrite($fp, "<?php __halt_compiler(); ?>\n" . str_repeat("\0", 65536)); }
        $ip = lock_rate_limit_ip_key((string)($_SERVER['REMOTE_ADDR'] ?? '127.0.0.1'));
        $h = hash_hmac('sha256', $ip, gmdate('Y-m-d') . '|' . $pep, true);
        $idx = unpack('V', substr($h, 0, 4))[1] & 4095;
        $tag = unpack('V', substr($h, 4, 4))[1] ?: 1;
        $now = time();
        fseek($fp, 28 + $idx * 16);
        $raw = fread($fp, 16);
        $b = ($raw !== false && strlen($raw) === 16) ? unpack('VipTag/VlastTs/ftokens/VfailCount', $raw) : ['ipTag' => 0, 'lastTs' => $now, 'tokens' => 60.0, 'failCount' => 0];
        if ($b['ipTag'] !== $tag) $b = ['ipTag' => $tag, 'lastTs' => $now, 'tokens' => 60.0, 'failCount' => 0];
        else { $b['tokens'] = min(60.0, $b['tokens'] + max(0, $now - $b['lastTs']) * 2.0); $b['lastTs'] = $now; }
        $allow = $b['tokens'] >= 1.0;
        if ($allow) $b['tokens'] -= 1.0;
        fseek($fp, 28 + $idx * 16);
        fwrite($fp, pack('VVfV', $b['ipTag'], $b['lastTs'], (float)$b['tokens'], (int)$b['failCount']));
        fflush($fp);
        fclose($fp);
        return $allow;
    });
}

function lock_consume_nonce(array $p, string $nonceKey, int $ttlSecs, int $now): bool {
    return lock_with_lock($p['meta'] . '/.nonces.lockdir', static function () use ($p, $nonceKey, $ttlSecs, $now): bool {
        $nf = $p['meta'] . '/nonces.json';
        $map = lock_read_json($nf) ?? [];
        foreach ($map as $k => $exp) { if ((int)$exp < $now) unset($map[$k]); }
        if (isset($map[$nonceKey]) && (int)$map[$nonceKey] >= $now) return false;
        $map[$nonceKey] = $now + $ttlSecs;
        lock_write_json($nf, $map);
        return true;
    });
}

function lock_build_selftest(string $dataDir, array $cfg, array $keys, int $now): array {
    $p = lock_paths($dataDir);
    $extSodium = (function_exists('sodium_crypto_sign_detached') && function_exists('sodium_crypto_sign_verify_detached')) ? 'pass' : 'fail';
    $sha3 = (in_array('sha3-256', hash_algos(), true) && hash('sha3-256', 'abc') === LOCK_SHA3_ABC_KAT) ? 'pass' : 'fail';
    $fsyncOk = 'fail'; $linkOk = 'fail'; $probeW = 'fail';
    $rnd = bin2hex(random_bytes(4));
    $t1 = $p['meta'] . '/.st1.' . getmypid() . '.' . $rnd; $t2 = $p['meta'] . '/.st2.' . getmypid() . '.' . $rnd; $tl = $p['meta'] . '/.stl.' . getmypid() . '.' . $rnd;
    @unlink($t1); @unlink($t2); @unlink($tl);
    $fp = @fopen($t1, 'xb');
    if ($fp !== false) {
        $w = fwrite($fp, 'kat1') === 4 && fflush($fp);
        $fs = $w && function_exists('fsync') && fsync($fp);
        fclose($fp);
        $fsyncOk = $fs ? 'pass' : 'fail'; $probeW = $w ? 'pass' : 'fail';
        if (@file_put_contents($t2, 'kat2') === 4 && @link($t1, $tl) && !@link($t2, $tl) && @file_get_contents($tl) === 'kat1') $linkOk = 'pass';
    }
    @unlink($t1); @unlink($t2); @unlink($tl);
    @ignore_user_abort(true);
    $abortOk = (ignore_user_abort() === 1) ? 'pass' : 'fail';
    $used = lock_used_inodes_get($p); $free = max(0, $cfg['max_inodes'] - $used);
    $inodeOk = ($free > 0) ? 'pass' : 'fail';
    $fastcgi = function_exists('fastcgi_finish_request') ? 'pass' : 'not_applicable';
    $checks = ['ext_sodium' => $extSodium, 'sha3_256' => $sha3, 'atomic_link_eexist' => $linkOk, 'fsync' => $fsyncOk, 'ignore_user_abort' => $abortOk, 'storage_writable' => $probeW, 'inode_budget' => $inodeOk, 'fastcgi_finish_request' => $fastcgi];
    $allPassed = ($free > 0) && !in_array('fail', $checks, true);
    $line = implode(',', array_values($checks)) . ',' . $free;
    $msg = "HUMOCO-LOCK-SELFTEST-V1\nphp\n{$now}\n{$keys['pkHex']}\n" . ($allPassed ? '1' : '0') . "\n" . hash('sha256', $line);
    $report = ['runtime' => 'php', 'checked_at' => $now, 'lock_pub' => $keys['pkHex'], 'php_version' => PHP_VERSION, 'checks' => $checks, 'free_inodes' => $free, 'all_passed' => $allPassed, 'sig' => bin2hex(lock_sign($keys['sk64'], $msg))];
    lock_write_json($p['meta'] . '/selftest.json', $report);
    return $report;
}

function lock_get_info_payload(array $config, string $configFile, string $dataDir, int $now): ?array {
    if (PHP_VERSION_ID < 80100) return null;
    $cfg = lock_cfg($config);
    if (!$cfg['enabled']) return null;
    try {
        $p = lock_paths($dataDir); $keys = lock_load_or_init_keys($dataDir);
        $selftest = lock_read_json($p['meta'] . '/selftest.json') ?? lock_build_selftest($dataDir, $cfg, $keys, $now);
        $del = lock_read_json($p['meta'] . '/delegation.json');
        $used = lock_used_inodes_get($p);
        return ['lock_pub' => $keys['pkHex'], 'delegation' => $del, 'max_retention_quarter' => $cfg['max_retention_quarter'], 'max_inodes' => $cfg['max_inodes'], 'used_inodes' => $used, 'inode_warning' => ($used * 100 >= $cfg['max_inodes'] * 80), 'max_entries_per_bucket' => $cfg['max_entries_per_bucket'], 'max_entries_per_bound_bucket' => $cfg['max_entries_per_bound_bucket'], 'pow_base_bits' => $cfg['pow_base_bits'], 'allow_pow_tickets' => $cfg['allow_pow_tickets'], 'ticket_pow_bits' => $cfg['ticket_pow_bits'], 'selftest' => $selftest];
    } catch (LockAbort) { return null; }
}

function lock_is_valid_url(mixed $url): bool {
    if (!is_string($url) || $url === '' || strlen($url) > 2048 || preg_match('/[\p{C}\s]/u', $url) !== 0) return false;
    if (str_starts_with($url, 'https://')) {
        $isHttps = true;
        $rest = substr($url, 8);
    } elseif (str_starts_with($url, 'http://')) {
        $isHttps = false;
        $rest = substr($url, 7);
    } else {
        return false;
    }
    $authority = preg_split('/[\/?#]/', $rest, 2)[0];
    if ($authority === '' || str_contains($authority, '@')) return false;
    if (str_starts_with($authority, '[')) {
        $end = strpos($authority, ']');
        if ($end === false) return false;
        $host = substr($authority, 0, $end + 1);
        $tail = substr($authority, $end + 1);
        if ($tail === '') {
            $portPart = null;
        } elseif (str_starts_with($tail, ':')) {
            $portPart = substr($tail, 1);
        } else {
            return false;
        }
    } else {
        $colon = strpos($authority, ':');
        if ($colon !== false) {
            $host = substr($authority, 0, $colon);
            $portPart = substr($authority, $colon + 1);
        } else {
            $host = $authority;
            $portPart = null;
        }
    }
    if ($host === '' || (str_starts_with($host, '[') && strlen($host) <= 2)) return false;
    if ($portPart !== null) {
        if ($portPart === '' || !ctype_digit($portPart) || (int)$portPart > 65535) return false;
    }
    if ($isHttps) return true;
    return in_array(strtolower($host), ['127.0.0.1', 'localhost', '[::1]'], true);
}

function lock_encode_server(array $s, int $gCount): ?string {
    $wu = $s['write_url'] ?? null; $ru = $s['read_url'] ?? null;
    $ap = lock_hex_bytes($s['admin_pub'] ?? null, 32); $lp = lock_hex_bytes($s['lock_pub'] ?? null, 32);
    $ia = $s['locator_issued_at'] ?? null;
    $lsig = lock_hex_bytes($s['locator_sig'] ?? null, 64);
    $nb = $s['nominated_by'] ?? null;
    if (!lock_is_valid_url($wu) || !lock_is_valid_url($ru) || $ap === null || $lp === null || !is_int($ia) || $ia <= 0 || $lsig === null) return null;
    $msg = "HUMOCO-LOCK-DELEGATE-V1\n{$s['admin_pub']}\n{$s['lock_pub']}\n{$wu}\n{$ru}\n{$ia}";
    if (!lock_verify_sig($ap, $lsig, $msg)) return null;
    if ($nb === 'creator') $nbBytes = "\x00";
    elseif (is_array($nb) && isset($nb['cosigner']) && is_int($nb['cosigner']) && $nb['cosigner'] >= 0 && $nb['cosigner'] < $gCount) $nbBytes = "\x01" . chr($nb['cosigner']);
    else return null;
    return $ap . $lp . $nbBytes;
}

function lock_validate_committee(array $servers, int $q): ?array {
    if (!array_is_list($servers)) return null;
    $n = count($servers);
    if ($n < 1 || $n > 5 || $q < 1 || $q > $n || (2 * $q <= $n)) return null;
    $seen = [];
    foreach ($servers as $s) {
        if (!is_array($s)) return null;
        $lp = $s['lock_pub'] ?? null;
        if (lock_hex_bytes($lp, 32) === null || isset($seen[$lp])) return null;
        $seen[$lp] = true;
    }
    return ['members' => array_keys($seen), 'threshold' => $q];
}

function lock_rev1_anchor_id(array $m): ?string {
    $chain = $m['migration_chain'] ?? null;
    $thr = $m['threshold'] ?? null;
    if (($m['revision'] ?? 0) !== 1 || !is_array($chain) || $chain !== [] || !is_int($thr) || !is_int($m['issued_at_ms'] ?? null) || $m['issued_at_ms'] <= 0) return null;
    $q = $m['retain_until_quarter'] ?? null;
    if (!is_int($q) || lock_decode_quarter($q) === null) return null;
    $auth = $m['authority'] ?? null;
    if (!is_array($auth)) return null;
    $cMig = lock_hex_bytes($auth['creator_mig_pub'] ?? null, 32); $gPubs = $auth['cosigner_mig_pubs'] ?? null;
    if ($cMig === null || !is_array($gPubs) || !array_is_list($gPubs) || count($gPubs) > 32) return null;
    $gBin = ''; $seenAuth = [$cMig => true];
    foreach ($gPubs as $gp) { $gb = lock_hex_bytes($gp, 32); if ($gb === null || isset($seenAuth[$gb])) return null; $seenAuth[$gb] = true; $gBin .= $gb; }
    $gCnt = count($gPubs); $srvs = $m['servers'] ?? null; $succs = $m['successors'] ?? null;
    if (!is_array($srvs) || !is_array($succs) || !array_is_list($srvs) || !array_is_list($succs) || lock_validate_committee($srvs, $thr) === null) return null;
    $sBin = ''; $activePks = [];
    foreach ($srvs as $s) { $enc = is_array($s) ? lock_encode_server($s, $gCnt) : null; if ($enc === null) return null; $sBin .= $enc; $activePks[$s['lock_pub']] = true; }
    $suBin = ''; $suPks = [];
    foreach ($succs as $s) {
        $enc = is_array($s) ? lock_encode_server($s, $gCnt) : null;
        if ($enc === null || isset($activePks[$s['lock_pub']]) || isset($suPks[$s['lock_pub']])) return null;
        $suPks[$s['lock_pub']] = true; $suBin .= $enc;
    }
    return hash('sha256', "HUMOCO_ANCHOR_MANIFEST_V1\0" . pack('P', 1) . chr($thr) . chr(count($srvs)) . $sBin . pack('v', count($succs)) . $suBin . $cMig . chr($gCnt) . $gBin . pack('P', $m['issued_at_ms']) . pack('v', $q), true);
}

function lock_parse_entry(string $wireHex): ?array {
    $wire = lock_hex_bytes($wireHex, LOCK_ENTRY_WIRE_LEN);
    if ($wire === null || substr($wire, 0, 4) !== 'HMLK' || ord($wire[4]) !== 1) return null;
    $ob = ord($wire[69]); $depth = unpack('V', substr($wire, 70, 4))[1];
    $hasChange = ord($wire[170]); $hasRoot = ord($wire[267]);
    if ($ob > 1 || ($hasChange !== 0 && $hasChange !== 1) || ($hasRoot !== 0 && $hasRoot !== 1)) return null;
    $parentSlot = substr($wire, 37, 32); $zeros32 = str_repeat("\0", 32);
    if ($hasChange === 0 && substr($wire, 171, 32) !== $zeros32) return null;
    if ($hasRoot === 0 && (substr($wire, 268, 64) !== str_repeat("\0", 64) || $depth === 0)) return null;
    if ($hasRoot === 1 && $depth !== 0) return null;
    if ($depth === 0 && ($parentSlot !== $zeros32 || $ob !== 0)) return null;
    if ($depth > 0 && $parentSlot === $zeros32) return null;
    $idBytes = substr($wire, 0, LOCK_ENTRY_ID_LEN);
    return [
        'wire' => $wire, 'hex' => $wireHex, 'idBytes' => $idBytes, 'entryHash' => hash('sha256', 'HUMOCO_LOCK_ENTRY_V1' . $idBytes, true),
        'slot' => substr($wire, 5, 32), 'parentSlot' => $parentSlot, 'ob' => $ob, 'depth' => $depth,
        'childLock' => substr($wire, 74, 32), 'senderPub' => substr($wire, 106, 32), 'recvHash' => substr($wire, 138, 32),
        'hasChange' => $hasChange, 'changeHash' => $hasChange === 1 ? substr($wire, 171, 32) : null,
        'causalSig' => substr($wire, 203, 64), 'rootMigSig' => $hasRoot === 1 ? substr($wire, 268, 64) : null, 'powNonceLe' => substr($wire, LOCK_ENTRY_ID_LEN, 8),
    ];
}

function lock_verify_entry(array $e, string $anchor32, string $creatorMig32, int $powBaseBits, ?array $parent): ?string {
    $reqBits = min(16, max(0, $powBaseBits));
    if ($reqBits > 0 && lock_zero_bits(hash('sha256', 'HUMOCO_LOCK_POW_V1' . $e['slot'] . $e['childLock'] . pack('V', $e['depth']) . $e['powNonceLe'], true)) < $reqBits) return 'Insufficient lock entry proof-of-work';
    $ch = $e['changeHash'] ?? str_repeat("\0", 32);
    $cDig = hash('sha256', 'HUMOCO_CAUSAL_OUTPUT_V1' . $anchor32 . $e['slot'] . $e['parentSlot'] . chr($e['ob']) . pack('V', $e['depth']) . $e['childLock'] . $e['senderPub'] . $e['recvHash'] . chr($e['hasChange']) . $ch, true);
    if (!lock_verify_sig($e['senderPub'], $e['causalSig'], $cDig)) return 'Invalid causal_sig';
    if ($e['depth'] === 0) {
        if ($parent !== null || $e['rootMigSig'] === null) return 'Invalid depth 0 root entry';
        return lock_verify_sig($creatorMig32, $e['rootMigSig'], hash('sha256', 'HUMOCO_ROOT_MIG_AUTH_V1' . $anchor32 . $e['slot'] . $e['senderPub'], true)) ? null : 'Invalid root_mig_sig';
    }
    if ($parent === null || $parent['slot'] !== $e['parentSlot'] || $e['depth'] !== $parent['depth'] + 1) return 'Causal parent mismatch';
    $expHash = ($e['ob'] === 0) ? $parent['recvHash'] : $parent['changeHash'];
    return ($expHash !== null && hash('sha3-256', $e['senderPub'], true) === $expHash) ? null : 'Sender key does not match parent output';
}

function lock_verify_receipt(array $r, string $expectedLock32, string $expectedBucket32): bool {
    $kStr = $r['kind'] ?? null;
    if ($kStr === 'first_write') $kb = 0; elseif ($kStr === 'conflict_seen') $kb = 1; else return false;
    $lp = lock_hex_bytes($r['lock_pub'] ?? null, 32); $bk = lock_hex_bytes($r['bucket'] ?? null, 32);
    $sl = lock_hex_bytes($r['slot'] ?? null, 32); $cl = lock_hex_bytes($r['child_lock'] ?? null, 32);
    $eh = lock_hex_bytes($r['entry_hash'] ?? null, 32); $bh = lock_hex_bytes($r['bucket_head'] ?? null, 32);
    $rn = lock_hex_bytes($r['recipient_nonce'] ?? null, 32); $sig = lock_hex_bytes($r['sig'] ?? null, 64);
    $q = $r['retain_until_quarter'] ?? null; $mrev = $r['manifest_revision'] ?? null; $ws = $r['write_seq'] ?? null;
    if ($lp !== $expectedLock32 || $bk !== $expectedBucket32 || $sl === null || $cl === null || $eh === null || $bh === null || $rn === null || $rn === str_repeat("\0", 32) || $sig === null || !is_int($q) || lock_decode_quarter($q) === null || !is_int($mrev) || $mrev < 1 || !is_int($ws) || $ws < 0 || ($kb === 0 && $ws === 0)) return false;
    return lock_verify_sig($lp, $sig, hash('sha256', 'HUMOCO_LOCK_RECEIPT_V1' . chr($kb) . $lp . $bk . $sl . $cl . $eh . pack('v', $q) . pack('P', $mrev) . pack('P', $ws) . $bh . $rn, true));
}

function lock_sign_receipt(string $sk64, string $pk32, string $bucket32, int $q, int $manifestRev, string $nonce32, array $pending): array {
    $kb = ($pending['kind'] === 'first_write') ? 0 : 1;
    $dig = hash('sha256', 'HUMOCO_LOCK_RECEIPT_V1' . chr($kb) . $pk32 . $bucket32 . $pending['slot'] . $pending['childLock'] . $pending['entryHash'] . pack('v', $q) . pack('P', $manifestRev) . pack('P', $pending['writeSeq']) . $pending['head'] . $nonce32, true);
    return ['kind' => $pending['kind'], 'lock_pub' => bin2hex($pk32), 'bucket' => bin2hex($bucket32), 'slot' => bin2hex($pending['slot']), 'child_lock' => bin2hex($pending['childLock']), 'entry_hash' => bin2hex($pending['entryHash']), 'retain_until_quarter' => $q, 'manifest_revision' => $manifestRev, 'write_seq' => $pending['writeSeq'], 'bucket_head' => bin2hex($pending['head']), 'recipient_nonce' => bin2hex($nonce32), 'sig' => bin2hex(lock_sign($sk64, $dig))];
}

function lock_check_revoked(string $dataDir): void {
    $rev = lock_read_json($dataDir . '/revocation.json');
    if ($rev !== null) lock_fail(410, 'This sync service has been revoked', ['revocation' => $rev]);
}

function lock_auth_admin(string $adminPubHex, array $p, string $action, string $rawBody, int $now): void {
    $pk = strtolower(trim((string)($_SERVER['HTTP_X_DROP_PUBKEY'] ?? '')));
    $ts = lock_is_int_timestamp($_SERVER['HTTP_X_DROP_TIMESTAMP'] ?? null);
    $nonce = strtolower(trim((string)($_SERVER['HTTP_X_DROP_NONCE'] ?? '')));
    $sig = strtolower(trim((string)($_SERVER['HTTP_X_DROP_SIGNATURE'] ?? '')));
    if ($ts === null || preg_match('/\A[0-9a-f]{64}\z/', $pk) !== 1 || preg_match('/\A[0-9a-f]{32}\z/', $nonce) !== 1 || preg_match('/\A[0-9a-f]{128}\z/', $sig) !== 1) lock_fail(400, 'Missing or invalid auth headers');
    if ($adminPubHex === '' || !hash_equals($adminPubHex, $pk)) lock_fail(403, 'Admin pubkey required');
    if (!lock_in_time_window($ts, $now, 60)) lock_fail(401, 'Timestamp outside allowed window');
    if (!lock_verify_sig(hex2bin($pk), hex2bin($sig), "HUMOCO-DROP-ADMIN-V1\n{$action}\n{$ts}\n{$nonce}\n" . hash('sha256', $rawBody))) lock_fail(401, 'Invalid admin signature');
    if (!lock_consume_nonce($p, "admin:{$nonce}", 120, $now)) lock_fail(409, 'Nonce already used');
}

function lock_read_members(string $configFile): array {
    $raw = @file_get_contents(dirname($configFile) . '/members.lock.php');
    if ($raw === false || strlen($raw) <= 28) return [];
    $d = json_decode(substr($raw, 28), true);
    return (is_array($d) && isset($d['pubkeys']) && is_array($d['pubkeys'])) ? $d['pubkeys'] : [];
}

function lock_auto_expire_pre_freeze(array &$b, int $now): bool {
    if (is_array($b['freeze_state']) && isset($b['freeze_state']['pre_proposal']) && $now >= (int)$b['freeze_state']['pre_proposal']['expires_at']) {
        $b['freeze_state'] = 'active';
        return true;
    }
    return false;
}

function lock_is_retention_expired(int $q, int $now): bool {
    $thr = lock_purge_after_secs($q);
    return $thr === null || $now >= $thr;
}

function lock_qc_matches_entry(array $qc, array $e, array $comm, string $a32, int $q, int $rev): bool {
    $qcSlot = $qc['slot'] ?? null; $qcCl = $qc['child_lock'] ?? null; $rs = $qc['receipts'] ?? null;
    if (!is_string($qcSlot) || !is_string($qcCl) || !is_array($rs) || count($rs) < $comm['threshold']) return false;
    $memSet = array_flip($comm['members']); $seen = []; $ehHex = bin2hex($e['entryHash']);
    foreach ($rs as $r) {
        if (!is_array($r)) return false;
        $lph = $r['lock_pub'] ?? ''; $lp = lock_hex_bytes($lph, 32);
        if ($lp === null || !isset($memSet[$lph]) || isset($seen[$lph]) || ($r['kind'] ?? '') !== 'first_write'
            || ($r['slot'] ?? '') !== $qcSlot || ($r['child_lock'] ?? '') !== $qcCl || ($r['entry_hash'] ?? '') !== $ehHex
            || ($r['retain_until_quarter'] ?? -1) !== $q || ($r['manifest_revision'] ?? -1) !== $rev
            || !lock_verify_receipt($r, $lp, hash('sha256', 'HUMOCO_SYNC_BUCKET_V1' . $a32 . $lp, true))) return false;
        $seen[$lph] = true;
    }
    return count($seen) >= $comm['threshold'];
}

function lock_has_valid_qc(array $e, array $qcs, ?array $activeComm, string $a32, int $q, int $rev): bool {
    if ($activeComm === null) return false;
    $slotHex = bin2hex($e['slot']); $clHex = bin2hex($e['childLock']);
    foreach ($qcs as $qc) {
        if (!is_array($qc) || ($qc['slot'] ?? '') !== $slotHex || ($qc['child_lock'] ?? '') !== $clHex) continue;
        if (lock_qc_matches_entry($qc, $e, $activeComm, $a32, $q, $rev)) return true;
    }
    return false;
}

function lock_max_valid_qc_rev_for_conflict(array $e, array $qcs, ?array $histComms, string $a32, int $q, int $originRev, int $activeRev): ?int {
    if ($histComms === null || empty($qcs)) return null;
    $minRev = max(1, $originRev);
    if ($minRev > $activeRev) return null;
    $slotHex = bin2hex($e['slot']); $clHex = bin2hex($e['childLock']);
    for ($r = $activeRev; $r >= $minRev; $r--) {
        $commR = $histComms[$r - 1] ?? null;
        if (!is_array($commR)) continue;
        if ($r < $activeRev && (int)$commR['threshold'] < 2) continue;
        foreach ($qcs as $qc) {
            if (!is_array($qc) || ($qc['slot'] ?? '') !== $slotHex || ($qc['child_lock'] ?? '') !== $clHex) continue;
            if (lock_qc_matches_entry($qc, $e, $commR, $a32, $q, $r)) return $r;
        }
    }
    return null;
}

function lock_resolve_strict_qc_winner(array $entries, array $qcs, ?array $histComms, string $a32, int $q, int $originRev, int $activeRev): array {
    if (empty($qcs)) return ['tie' => false, 'winner' => null];
    $bestRev = null;
    $best = [];
    foreach ($entries as $e) {
        $rev = lock_max_valid_qc_rev_for_conflict($e, $qcs, $histComms, $a32, $q, $originRev, $activeRev);
        if ($rev === null) continue;
        if ($bestRev === null || $rev > $bestRev) {
            $bestRev = $rev;
            $best = [$e];
        } elseif ($rev === $bestRev) {
            $best[] = $e;
        }
    }
    if ($bestRev !== null && count($best) === 1) return ['tie' => false, 'winner' => $best[0]];
    if ($bestRev !== null && count($best) >= 2) return ['tie' => true, 'winner' => null];
    return ['tie' => false, 'winner' => null];
}

function lock_handle_ticket(array $cfg, array $keys, string $configFile, string $dataDir, string $adminPubHex, int $now): never {
    lock_check_revoked($dataDir);
    $p = lock_paths($dataDir); $rawBody = lock_read_bounded_body(16384, 'Lock ticket payload too large');
    $req = lock_json_decode_strict($rawBody, $reqOk);
    if (!$reqOk) lock_fail(400, 'Invalid lock_ticket JSON');
    $a32 = is_array($req) ? lock_hex_bytes($req['anchor_id'] ?? null, 32) : null; $q = is_array($req) ? ($req['retain_until_quarter'] ?? null) : null;
    if ($a32 === null || !is_int($q) || lock_decode_quarter($q) === null) lock_fail(400, 'Invalid lock_ticket JSON');
    $brsRaw = $req['bound_root_slot'] ?? null; $brs32 = null; $brsHex = null;
    if ($brsRaw !== null) {
        $brs32 = lock_hex_bytes($brsRaw, 32);
        if ($brs32 === null || $brs32 === str_repeat("\0", 32)) lock_fail(400, 'Invalid bound_root_slot');
        $brsHex = bin2hex($brs32);
    }
    if (lock_is_retention_expired($q, $now)) lock_fail(410, 'retention_expired');
    if ($q > $cfg['max_retention_quarter']) lock_fail(422, 'Requested retain_until_quarter exceeds server lock.max_retention_quarter');

    if (isset($_SERVER['HTTP_X_DROP_PUBKEY']) || isset($_SERVER['HTTP_X_DROP_TIMESTAMP']) || isset($_SERVER['HTTP_X_DROP_NONCE']) || isset($_SERVER['HTTP_X_DROP_SIGNATURE'])) {
        $pk = strtolower(trim((string)($_SERVER['HTTP_X_DROP_PUBKEY'] ?? '')));
        $ts = lock_is_int_timestamp($_SERVER['HTTP_X_DROP_TIMESTAMP'] ?? null);
        $nonce = strtolower(trim((string)($_SERVER['HTTP_X_DROP_NONCE'] ?? '')));
        $sig = strtolower(trim((string)($_SERVER['HTTP_X_DROP_SIGNATURE'] ?? '')));
        if ($ts === null || preg_match('/\A[0-9a-f]{64}\z/', $pk) !== 1 || preg_match('/\A[0-9a-f]{32}\z/', $nonce) !== 1 || preg_match('/\A[0-9a-f]{128}\z/', $sig) !== 1) lock_fail(400, 'Missing or invalid auth headers');
        if (!lock_in_time_window($ts, $now, 60)) lock_fail(401, 'Timestamp outside allowed window');
        if (!lock_verify_sig(hex2bin($pk), hex2bin($sig), "HUMOCO-DROP-REQ-V1\nPOST\nlock_ticket\n{$ts}\n{$nonce}\n" . hash('sha256', $rawBody))) lock_fail(401, 'Invalid request signature');
        if (!lock_consume_nonce($p, "req:{$nonce}", 120, $now)) lock_fail(409, 'Nonce already used');
        if (!($adminPubHex !== '' && hash_equals($adminPubHex, $pk)) && !in_array($pk, lock_read_members($configFile), true)) lock_fail(403, 'Account is not authorized for lock tickets');
    } else {
        if (!$cfg['allow_pow_tickets']) lock_fail(401, 'Authentication required for lock_ticket');
        $pts = $req['pow_timestamp'] ?? null; $pn = $req['pow_nonce'] ?? null;
        if (!is_int($pts) || $pts < 0 || !is_int($pn) || $pn < 0) lock_fail(400, 'Missing or invalid pow_timestamp or pow_nonce');
        if (!lock_in_time_window($pts, $now, 300)) lock_fail(401, 'Ticket PoW timestamp outside allowed 300s window');
        if (lock_zero_bits(hash('sha256', 'HUMOCO_LOCK_TICKET_POW_V1' . $a32 . pack('v', $q) . pack('P', $pts) . pack('P', $pn), true)) < $cfg['ticket_pow_bits']) lock_fail(422, 'Insufficient lock_ticket proof-of-work');
        if (!lock_consume_nonce($p, "tpow:{$req['anchor_id']}:{$q}:{$pts}:{$pn}", 600, $now)) lock_fail(409, 'Ticket PoW replay rejected');
    }

    $bHex = hash('sha256', 'HUMOCO_SYNC_BUCKET_V1' . $a32 . $keys['pk32']);
    $b = lock_read_json($p['meta'] . "/buckets/{$bHex}.json");
    if ($b !== null) {
        if (lock_is_retention_expired((int)$b['retain_until_quarter'], $now)) lock_fail(410, 'retention_expired');
        if ((!empty($b['ticket_admitted']) || ($b['bound_root_slot'] ?? null) !== null) && ($b['bound_root_slot'] ?? null) !== $brsHex) lock_fail(409, 'bound_root_slot mismatch with existing bucket');
        lock_auto_expire_pre_freeze($b, $now);
        if (is_array($b['freeze_state'])) {
            $fk = (string)array_key_first($b['freeze_state']);
            lock_fail(409, match ($fk) {
                'self_frozen' => 'bucket_self_frozen',
                'pre_proposal' => 'pre_proposal_frozen',
                'permanent_proposal' => 'proposal_frozen',
                default => $fk,
            });
        }
    }
    if ($b === null && lock_bucket_count($p) >= $cfg['max_buckets']) lock_fail(507, 'Lock bucket budget exhausted');
    if (lock_used_inodes_get($p) >= $cfg['max_inodes']) lock_fail(507, 'Lock inode budget exhausted');
    $brsBytes = $brs32 !== null ? "\x01" . $brs32 : "\x00";
    $dig = hash('sha256', 'HUMOCO_GENESIS_TICKET_V1' . $a32 . pack('v', $q) . pack('P', $now) . $keys['pk32'] . $brsBytes, true);
    lock_ok(200, ['ticket' => ['anchor_id' => $req['anchor_id'], 'retain_until_quarter' => $q, 'issued_at' => $now, 'lock_pub' => $keys['pkHex'], 'bound_root_slot' => $brsHex, 'sig' => bin2hex(lock_sign($keys['sk64'], $dig))]]);
}

function lock_admit_bucket_manifest_and_ticket(array $cfg, array $keys, array $req, string $a32, string $aHex, ?int $expectedQuarter, bool $allowMigrated = false): array {
    $m = $req['manifest'] ?? null; $t = $req['genesis_ticket'] ?? null;
    if (!is_array($m) || !is_array($t)) lock_fail(400, 'Missing AnchorManifest or GenesisTicket for bucket admission');
    if ($allowMigrated) {
        require_once __DIR__ . '/lock_rotation.php';
        $comms = lock_verify_manifest_chain($m, $a32) ?? lock_fail(400, 'Invalid AnchorManifest chain');
        $comm = $comms[count($comms) - 1] ?? null;
    } else {
        if ((int)($m['revision'] ?? 0) !== 1) lock_fail(400, 'Initial bucket creation requires revision 1');
        if (lock_rev1_anchor_id($m) !== $a32) lock_fail(400, 'Manifest rev1_anchor_id mismatch');
        $comm = lock_validate_committee($m['servers'], (int)$m['threshold']);
    }
    if ($comm === null || !in_array($keys['pkHex'], $comm['members'], true)) lock_fail(400, 'This server lock_pub is not in manifest committee');
    $q = (int)$m['retain_until_quarter'];
    if ($expectedQuarter !== null && $q !== $expectedQuarter) lock_fail(401, 'Invalid or mismatched GenesisTicket');
    $tSig = lock_hex_bytes($t['sig'] ?? null, 64); $tIss = $t['issued_at'] ?? null;
    $tBrsRaw = $t['bound_root_slot'] ?? null; $tBrs32 = null; $tBrsHex = null;
    if ($tBrsRaw !== null) {
        $tBrs32 = lock_hex_bytes($tBrsRaw, 32);
        if ($tBrs32 === null || $tBrs32 === str_repeat("\0", 32)) lock_fail(401, 'Invalid or mismatched GenesisTicket');
        $tBrsHex = bin2hex($tBrs32);
    }
    $tBrsBytes = $tBrs32 !== null ? "\x01" . $tBrs32 : "\x00";
    $tDig = is_int($tIss) && $tIss > 0 ? hash('sha256', 'HUMOCO_GENESIS_TICKET_V1' . $a32 . pack('v', $q) . pack('P', $tIss) . $keys['pk32'] . $tBrsBytes, true) : '';
    if (($t['anchor_id'] ?? '') !== $aHex || ($t['lock_pub'] ?? '') !== $keys['pkHex'] || ($t['retain_until_quarter'] ?? -1) !== $q || $tSig === null || $tDig === '' || !lock_verify_sig($keys['pk32'], $tSig, $tDig)) lock_fail(401, 'Invalid or mismatched GenesisTicket');
    if (!empty($m['authority']['cosigner_mig_pubs']) && $tBrsHex === null) lock_fail(422, 'Cosigner-anchored bucket requires bound_root_slot GenesisTicket');
    return [$m, $q, $tBrsHex];
}

function lock_handle_batch(array $cfg, array $keys, string $dataDir, int $now): never {
    lock_check_revoked($dataDir);
    $p = lock_paths($dataDir); $raw = lock_read_bounded_body(262144, 'Lock payload too large');
    $req = lock_json_decode_strict($raw, $reqOk);
    if (!$reqOk || !is_array($req)) lock_fail(400, 'Invalid lock JSON');

    if (($req['probe'] ?? false) === true) {
        $cnRaw = $req['client_nonce'] ?? null;
        $cn = is_string($cnRaw) ? trim($cnRaw) : null; $nb = lock_hex_bytes($cn, 32);
        if ($nb === null || $nb === str_repeat("\0", 32)) lock_fail(400, 'Invalid probe client_nonce');
        lock_ok(200, ['probe_ok' => true, 'lock_pub' => $keys['pkHex'], 'client_nonce' => $cn, 'server_time' => $now, 'sig' => bin2hex(lock_sign($keys['sk64'], "HUMOCO-LOCK-PROBE-V1\n{$keys['pkHex']}\n{$cn}\n{$now}"))]);
    }

    $a32 = lock_hex_bytes($req['anchor_id'] ?? null, 32); $b32 = lock_hex_bytes($req['bucket'] ?? null, 32);
    $rn32 = lock_hex_bytes($req['recipient_nonce'] ?? null, 32); $rawEntries = $req['entries'] ?? null;
    if ($a32 === null || $b32 === null || $rn32 === null || $rn32 === str_repeat("\0", 32) || !is_array($rawEntries) || !array_is_list($rawEntries) || count($rawEntries) < 1 || count($rawEntries) > 64) lock_fail(400, 'Invalid lock batch request JSON');
    if ($b32 !== hash('sha256', 'HUMOCO_SYNC_BUCKET_V1' . $a32 . $keys['pk32'], true)) lock_fail(400, 'bucket does not match derive_bucket(anchor_id, lock_pub)');

    $entries = [];
    foreach ($rawEntries as $eh) { $entries[] = (is_string($eh) ? lock_parse_entry($eh) : null) ?? lock_fail(400, 'Invalid LockEntry wire hex'); }
    $kr = $req['known_head_receipt'] ?? null;
    if ($kr !== null && (!is_array($kr) || !lock_verify_receipt($kr, $keys['pk32'], $b32))) lock_fail(401, 'Invalid signature on known_head_receipt');
    $qcs = $req['quorum_certificates'] ?? [];
    if (!is_array($qcs) || !array_is_list($qcs)) lock_fail(400, 'Invalid quorum_certificates');

    $bHex = bin2hex($b32); $aHex = bin2hex($a32);
    $bFile = $p['meta'] . "/buckets/{$bHex}.json"; $rFile = $p['meta'] . "/rotations/{$aHex}.json";

    $result = lock_with_lock($p['meta'] . "/buckets/{$bHex}.lockdir", static function () use ($cfg, $keys, $p, $req, $entries, $kr, $qcs, $a32, $b32, $aHex, $bHex, $bFile, $rFile, $now): array {
        $b = lock_read_json($bFile);
        if ($kr !== null) {
            if (lock_is_retention_expired((int)$kr['retain_until_quarter'], $now)) return ['code' => 410, 'body' => ['error' => 'retention_expired']];
            if ($b === null) {
                $tomb = ['anchor_id' => $aHex, 'retain_until_quarter' => $kr['retain_until_quarter'], 'creator_mig_pub' => str_repeat('00', 32), 'write_seq' => $kr['write_seq'], 'bucket_head' => $kr['bucket_head'], 'bound_root_slot' => null, 'ticket_admitted' => false, 'freeze_state' => ['self_frozen' => ['frozen_at' => $now, 'reason' => 'Rollback detected on missing bucket']], 'slots' => [], 'conflicts' => [], 'output_claims' => []];
                lock_write_json($bFile, $tomb);
                return ['code' => 409, 'body' => ['error' => 'bucket_self_frozen', 'bucket' => $bHex]];
            }
            if ((int)$kr['write_seq'] > (int)$b['write_seq'] || ((int)$kr['write_seq'] === (int)$b['write_seq'] && $kr['bucket_head'] !== $b['bucket_head'])) {
                $b['freeze_state'] = ['self_frozen' => ['frozen_at' => $now, 'reason' => 'Rollback detected against known_head_receipt']];
                lock_write_json($bFile, $b);
                return ['code' => 409, 'body' => ['error' => 'bucket_self_frozen', 'bucket' => $bHex]];
            }
        }
        $bExisted = ($b !== null);
        $newManifest = null;
        $bucketDirty = false;
        if ($bExisted) {
            if (lock_is_retention_expired((int)$b['retain_until_quarter'], $now)) return ['code' => 410, 'body' => ['error' => 'retention_expired']];
            $changed = lock_auto_expire_pre_freeze($b, $now); $fs = $b['freeze_state'];
            if (is_array($fs)) {
                if (isset($fs['self_frozen'])) return ['code' => 409, 'body' => ['error' => 'bucket_self_frozen', 'bucket' => $bHex]];
                if (isset($fs['pre_proposal'])) return ['code' => 409, 'body' => ['error' => 'pre_proposal_frozen', 'bucket' => $bHex, 'expires_at' => $fs['pre_proposal']['expires_at']]];
                if (isset($fs['permanent_proposal'])) { $pp = $fs['permanent_proposal']; return ['code' => 409, 'body' => ['error' => 'proposal_frozen', 'bucket' => $bHex, 'from_rev' => $pp['from_rev'], 'proposal_hash' => $pp['proposal_hash'], 'effective_at' => $pp['effective_at']]]; }
                if (isset($fs['epoch_frozen'])) return ['code' => 409, 'body' => ['error' => 'epoch_frozen', 'bucket' => $bHex, 'current_revision' => $fs['epoch_frozen']['committed_rev'], 'latest_manifest' => lock_read_json($p['anchors'] . "/{$aHex}.bin")]];
            }
            if ($changed) lock_write_json($bFile, $b);
            if (empty($b['ticket_admitted'])) {
                [$m, , $tBrsHex] = lock_admit_bucket_manifest_and_ticket($cfg, $keys, $req, $a32, $aHex, (int)$b['retain_until_quarter'], true);
                $rExist = lock_read_json($rFile);
                if ($rExist !== null && isset($rExist['active_manifest'])) {
                    require_once __DIR__ . '/lock_rotation.php';
                    if ((int)$m['revision'] !== (int)$rExist['active_manifest']['revision'] || !lock_manifests_share_chain_prefix($rExist['active_manifest'], $m)) {
                        lock_fail(409, 'Admission manifest conflicts with finalized rotation history on this server');
                    }
                }
                $exBrs = $b['bound_root_slot'] ?? null;
                if ($exBrs !== null && $tBrsHex !== null && $exBrs !== $tBrsHex) lock_fail(401, 'Invalid or mismatched GenesisTicket');
                if ($exBrs === null) $b['bound_root_slot'] = $tBrsHex;
                $b['ticket_admitted'] = true;
                $bucketDirty = true;
                $newManifest = $m;
            }
        } else {
            [$m, $q, $tBrsHex] = lock_admit_bucket_manifest_and_ticket($cfg, $keys, $req, $a32, $aHex, null);
            if (lock_is_retention_expired($q, $now)) return ['code' => 410, 'body' => ['error' => 'retention_expired']];
            if ($q > $cfg['max_retention_quarter']) lock_fail(422, 'Manifest retain_until_quarter exceeds server limit');
            if (lock_bucket_count($p) >= $cfg['max_buckets']) lock_fail(507, 'Lock bucket budget exhausted');
            if (lock_used_inodes_get($p) >= $cfg['max_inodes']) lock_fail(507, 'Lock inode budget exhausted');
            $b = ['anchor_id' => $aHex, 'retain_until_quarter' => $q, 'creator_mig_pub' => $m['authority']['creator_mig_pub'], 'write_seq' => 0, 'bucket_head' => hash('sha256', 'HUMOCO_BUCKET_INIT_V1' . $b32 . pack('v', $q)), 'bound_root_slot' => $tBrsHex, 'ticket_admitted' => true, 'freeze_state' => 'active', 'slots' => [], 'conflicts' => [], 'output_claims' => []];
            $newManifest = $m;
        }

        $q = (int)$b['retain_until_quarter']; $qStr = lock_format_quarter($q); $slotDir = $p['locks'] . "/{$qStr}/{$bHex}";
        $maxBucketEntries = (($b['bound_root_slot'] ?? null) !== null) ? $cfg['max_entries_per_bound_bucket'] : $cfg['max_entries_per_bucket'];
        $rRec = lock_read_json($rFile);
        $activeManifest = ($rRec !== null && isset($rRec['active_manifest'])) ? $rRec['active_manifest'] : $newManifest;
        $currentRev = is_array($activeManifest) ? (int)$activeManifest['revision'] : 1;
        $activeComm = null;
        $histComms = null;
        if (!empty($qcs)) {
            require_once __DIR__ . '/lock_rotation.php';
            if ($rRec !== null && isset($rRec['active_manifest'])) {
                $histComms = lock_verify_manifest_chain($rRec['active_manifest'], $a32) ?? lock_fail(500, 'Corrupted rotation manifest');
                $activeComm = $histComms[count($histComms) - 1] ?? null;
            } elseif ($newManifest !== null) {
                $histComms = lock_verify_manifest_chain($newManifest, $a32) ?? lock_fail(400, 'Invalid manifest chain');
                $activeComm = $histComms[count($histComms) - 1] ?? null;
            }
        }
        $preSeq = (int)$b['write_seq']; $preHead = (string)$b['bucket_head'];
        $cMig32 = hex2bin($b['creator_mig_pub']); $batchAcc = []; $batchPromotedFromConflict = []; $batchClaims = []; $pending = []; $conflict = null; $addedInodes = 0; $toWrite = []; $conflictRewrite = [];

        foreach ($entries as $idx => $e) {
            $slotHex = bin2hex($e['slot']); $pSlotHex = bin2hex($e['parentSlot']); $parents = []; $conflictsToResolve = []; $parentFromConflict = false;
            if ($e['depth'] === 0 && ($b['bound_root_slot'] ?? null) !== null && $slotHex !== $b['bound_root_slot']) {
                return ['code' => 403, 'body' => ['error' => 'Bucket restricted to bound_root_slot']];
            }
            if ($e['depth'] >= 1) {
                if (isset($batchAcc[$pSlotHex])) {
                    $parents = [$batchAcc[$pSlotHex]];
                    $parentFromConflict = isset($batchPromotedFromConflict[$pSlotHex]);
                } elseif (isset($b['slots'][$pSlotHex])) {
                    $pr = @file_get_contents("{$slotDir}/" . $b['slots'][$pSlotHex] . '.lock');
                    if ($pr !== false) $parents = [lock_parse_entry(bin2hex($pr))];
                } elseif (isset($b['conflicts'][$pSlotHex])) {
                    $parentFromConflict = true;
                    $cgP = $b['conflicts'][$pSlotHex];
                    $pOriginRev = (int)($cgP['origin_rev'] ?? $currentRev);
                    $pProv = $cgP['provenance'] ?? lock_fail(500, 'Missing conflict provenance');
                    $pWinner = $cgP['resolved_winner'] ?? null;
                    $pParsed = [];
                    foreach (($cgP['entries'] ?? []) as $ch) {
                        $pe = lock_parse_entry($ch);
                        if ($pe !== null) $pParsed[] = $pe;
                    }
                    $directCands = [];
                    if ($pProv === 'dual_qc_locked') {
                        $directCands = [];
                    } elseif (is_string($pWinner)) {
                        foreach ($pParsed as $pe) {
                            if (bin2hex($pe['entryHash']) === $pWinner) $directCands[] = [$pe, null];
                        }
                    } elseif (!empty($qcs)) {
                        $resP = lock_resolve_strict_qc_winner($pParsed, $qcs, $histComms, $a32, $q, $pOriginRev, $currentRev);
                        if ($resP['winner'] !== null) {
                            $directCands[] = [$resP['winner'], [$pSlotHex, bin2hex($resP['winner']['entryHash'])]];
                        }
                    }
                    foreach ($directCands as [$cand, $ownRes]) {
                        if ($ownRes !== null) $conflictsToResolve[] = $ownRes;
                        $cur = $cand;
                        $chainOk = true;
                        for ($hop = 0; $hop <= 256; $hop++) {
                            if ($cur['depth'] === 0) break;
                            $aSlotHex = bin2hex($cur['parentSlot']);
                            if (isset($batchAcc[$aSlotHex])) {
                                $chainOk = (lock_verify_entry($cur, $a32, $cMig32, $cfg['pow_base_bits'], $batchAcc[$aSlotHex]) === null);
                                break;
                            } elseif (isset($b['slots'][$aSlotHex])) {
                                $ar = @file_get_contents("{$slotDir}/" . $b['slots'][$aSlotHex] . '.lock');
                                $anc = ($ar !== false) ? lock_parse_entry(bin2hex($ar)) : null;
                                $chainOk = ($anc !== null && lock_verify_entry($cur, $a32, $cMig32, $cfg['pow_base_bits'], $anc) === null);
                                break;
                            } elseif (isset($b['conflicts'][$aSlotHex])) {
                                $acg = $b['conflicts'][$aSlotHex];
                                $aOrigRev = (int)($acg['origin_rev'] ?? $currentRev);
                                $aProv = $acg['provenance'] ?? lock_fail(500, 'Missing conflict provenance');
                                $aWin = $acg['resolved_winner'] ?? null;
                                $aParsed = [];
                                foreach (($acg['entries'] ?? []) as $ach) {
                                    $ape = lock_parse_entry($ach);
                                    if ($ape !== null) $aParsed[] = $ape;
                                }
                                if ($aProv === 'dual_qc_locked') {
                                    $chainOk = false; break;
                                } elseif (is_string($aWin)) {
                                    $anc = null;
                                    foreach ($aParsed as $ape) {
                                        if (bin2hex($ape['entryHash']) === $aWin) { $anc = $ape; break; }
                                    }
                                    if ($anc === null || lock_verify_entry($cur, $a32, $cMig32, $cfg['pow_base_bits'], $anc) !== null) { $chainOk = false; break; }
                                    $cur = $anc;
                                } elseif (!empty($qcs)) {
                                    $resA = lock_resolve_strict_qc_winner($aParsed, $qcs, $histComms, $a32, $q, $aOrigRev, $currentRev);
                                    $anc = $resA['winner'];
                                    if ($anc === null || lock_verify_entry($cur, $a32, $cMig32, $cfg['pow_base_bits'], $anc) !== null) {
                                        $chainOk = false; break;
                                    }
                                    $conflictsToResolve[] = [$aSlotHex, bin2hex($anc['entryHash'])];
                                    $cur = $anc;
                                } else {
                                    $chainOk = false; break;
                                }
                            } else {
                                $chainOk = false; break;
                            }
                        }
                        if ($chainOk) $parents[] = $cand;
                        else $conflictsToResolve = [];
                    }
                }
                else return ['code' => 422, 'body' => ['error' => 'missing_parent', 'detail' => 'Missing causal parent lock entry']];
            }
            $matchedParent = null;
            $matchedParentHashHex = null;
            if ($e['depth'] === 0) {
                $err = lock_verify_entry($e, $a32, $cMig32, $cfg['pow_base_bits'], null);
                if ($err !== null) return ['code' => 422, 'body' => ['error' => $err]];
            } else {
                foreach ($parents as $cand) { if ($cand !== null && lock_verify_entry($e, $a32, $cMig32, $cfg['pow_base_bits'], $cand) === null) { $matchedParent = $cand; break; } }
                if ($matchedParent === null) return ['code' => 422, 'body' => ['error' => 'Causal validation failed against parent']];
                $matchedParentHashHex = bin2hex($matchedParent['entryHash']);
                foreach ($conflictsToResolve as [$cSlotHex, $cWinEh]) {
                    $b['conflicts'][$cSlotHex]['resolved_winner'] = $cWinEh;
                    $bucketDirty = true;
                }
                $claimK = "{$matchedParentHashHex}:{$e['ob']}"; $claimed = $batchClaims[$claimK] ?? ($b['output_claims'][$claimK] ?? null);
                $slotExists = isset($b['slots'][$slotHex]) || isset($b['conflicts'][$slotHex]);
                if ($claimed !== null && $claimed !== $slotHex) {
                    if (!$slotExists) return ['code' => 409, 'body' => ['error' => 'output_branch_already_claimed', 'parent_slot' => $pSlotHex, 'output_branch' => $e['ob']]];
                    $claimedResolvedConflict = isset($b['conflicts'][$claimed]) && is_string($b['conflicts'][$claimed]['resolved_winner'] ?? null);
                    if (isset($batchAcc[$claimed]) || isset($b['slots'][$claimed]) || $claimedResolvedConflict) {
                        return ['code' => 409, 'body' => ['error' => 'output_branch_already_claimed', 'parent_slot' => $pSlotHex, 'output_branch' => $e['ob']]];
                    }
                }
            }
            $distinctRivalBlocks = false;
            if ($matchedParentHashHex !== null && $matchedParent !== null) {
                $distinctRivals = [];
                foreach ($b['conflicts'] as $rk => $rcg) {
                    if ($rk === $slotHex) continue;
                    foreach (($rcg['entries'] ?? []) as $rch) {
                        $re = lock_parse_entry($rch);
                        if ($re !== null && $re['depth'] >= 1 && $re['parentSlot'] === $e['parentSlot'] && $re['ob'] === $e['ob']
                            && lock_verify_entry($re, $a32, $cMig32, $cfg['pow_base_bits'], $matchedParent) === null) {
                            $distinctRivals[] = [$rk, $rcg, $re];
                            break;
                        }
                    }
                }
                if (!empty($distinctRivals)) {
                    $mkRivalPending = static function (array $re) use ($b): array {
                        return [
                            'kind' => 'conflict_seen',
                            'slot' => $re['slot'],
                            'childLock' => $re['childLock'],
                            'entryHash' => $re['entryHash'],
                            'writeSeq' => (int)$b['write_seq'],
                            'head' => hex2bin($b['bucket_head']),
                        ];
                    };
                    $dualQcRival = null;
                    foreach ($distinctRivals as [$rk, $rcg, $re]) {
                        if (($rcg['resolved_winner'] ?? null) !== null) {
                            return ['code' => 409, 'body' => ['error' => 'output_branch_already_claimed', 'parent_slot' => $pSlotHex, 'output_branch' => $e['ob']]];
                        }
                        $rProv = $rcg['provenance'] ?? lock_fail(500, 'Missing conflict provenance');
                        if ($rProv === 'dual_qc_locked' && $dualQcRival === null) {
                            $dualQcRival = $re;
                        }
                    }
                    if ($dualQcRival !== null) {
                        $conflict = [$idx, $slotHex, $mkRivalPending($dualQcRival), $dualQcRival['hex']];
                        break;
                    }
                    $eOriginRev = isset($b['conflicts'][$slotHex]) ? (int)($b['conflicts'][$slotHex]['origin_rev'] ?? $currentRev) : $currentRev;
                    $incQcRev = lock_max_valid_qc_rev_for_conflict($e, $qcs, $histComms, $a32, $q, $eOriginRev, $currentRev);
                    $maxRivQcRev = null;
                    $maxRivalIndices = [];
                    foreach ($distinctRivals as $ri => [$rk, $rcg, $re]) {
                        $rOriginRev = (int)($rcg['origin_rev'] ?? $currentRev);
                        $rivQcRev = lock_max_valid_qc_rev_for_conflict($re, $qcs, $histComms, $a32, $q, $rOriginRev, $currentRev);
                        if ($rivQcRev !== null) {
                            if ($maxRivQcRev === null || $rivQcRev > $maxRivQcRev) {
                                $maxRivQcRev = $rivQcRev;
                                $maxRivalIndices = [$ri];
                            } elseif ($rivQcRev === $maxRivQcRev) {
                                $maxRivalIndices[] = $ri;
                            }
                        }
                    }
                    if ($maxRivQcRev !== null) {
                        $leadRe = $distinctRivals[$maxRivalIndices[0]][2];
                        if ($incQcRev !== null && $incQcRev === $maxRivQcRev) {
                            foreach ($maxRivalIndices as $ri) {
                                $tiedRk = $distinctRivals[$ri][0];
                                $b['conflicts'][$tiedRk]['provenance'] = 'dual_qc_locked';
                                $b['conflicts'][$tiedRk]['resolved_winner'] = null;
                            }
                            if (isset($b['conflicts'][$slotHex])) {
                                $eGrp = []; $ePres = false;
                                foreach (($b['conflicts'][$slotHex]['entries'] ?? []) as $ech) {
                                    $ec = lock_parse_entry($ech);
                                    if ($ec !== null) {
                                        $eGrp[] = $ec;
                                        if ($ec['idBytes'] === $e['idBytes']) $ePres = true;
                                    }
                                }
                                if (!$ePres) {
                                    $eGrp[] = $e;
                                    usort($eGrp, static fn($x, $y) => strcmp($x['entryHash'], $y['entryHash']));
                                    $fileHexD = hash('sha256', 'HUMOCO_SYNC_FILE_V1' . $e['slot'] . $keys['pk32']);
                                    $conflictRewrite[$slotHex] = ["{$slotDir}/{$fileHexD}.lock", $eGrp[0]['wire']];
                                }
                                $b['conflicts'][$slotHex] = [
                                    'origin_rev' => $eOriginRev,
                                    'provenance' => 'dual_qc_locked',
                                    'resolved_winner' => null,
                                    'entries' => array_map(static fn($x) => $x['hex'], $eGrp),
                                ];
                            } elseif (!isset($b['slots'][$slotHex]) && (count($b['slots']) + count($b['conflicts']) < $maxBucketEntries)) {
                                $fileHexD = hash('sha256', 'HUMOCO_SYNC_FILE_V1' . $e['slot'] . $keys['pk32']);
                                $conflictRewrite[$slotHex] = ["{$slotDir}/{$fileHexD}.lock", $e['wire']];
                                $b['conflicts'][$slotHex] = [
                                    'origin_rev' => $currentRev,
                                    'provenance' => 'dual_qc_locked',
                                    'resolved_winner' => null,
                                    'entries' => [$e['hex']],
                                ];
                                $addedInodes++;
                            }
                            $bucketDirty = true;
                            $conflict = [$idx, $slotHex, $mkRivalPending($leadRe), $leadRe['hex']];
                            break;
                        }
                        if ($incQcRev === null || $maxRivQcRev > $incQcRev) {
                            $conflict = [$idx, $slotHex, $mkRivalPending($leadRe), $leadRe['hex']];
                            break;
                        }
                    } elseif ($incQcRev === null) {
                        if (!$slotExists) return ['code' => 409, 'body' => ['error' => 'output_branch_already_claimed', 'parent_slot' => $pSlotHex, 'output_branch' => $e['ob']]];
                        $distinctRivalBlocks = true;
                    }
                }
            }
            if (isset($b['conflicts'][$slotHex])) {
                $cg = $b['conflicts'][$slotHex];
                $originRev = (int)($cg['origin_rev'] ?? $currentRev);
                $provenance = $cg['provenance'] ?? lock_fail(500, 'Missing conflict provenance');
                $resolvedWinner = $cg['resolved_winner'] ?? null;
                $comp = null; $parsedGroup = []; $alreadyPresent = false;
                foreach (($cg['entries'] ?? []) as $ch) {
                    $cand = lock_parse_entry($ch);
                    if ($cand !== null) {
                        $parsedGroup[] = $cand;
                        if ($cand['idBytes'] === $e['idBytes']) $alreadyPresent = true;
                        elseif ($comp === null) $comp = $cand;
                    }
                }
                if ($comp === null && isset($parsedGroup[0])) $comp = $parsedGroup[0];
                if ($comp === null) lock_fail(500, 'Empty or corrupted conflict group');
                $eEhHex = bin2hex($e['entryHash']);
                $cPending = ['kind' => 'conflict_seen', 'slot' => $comp['slot'], 'childLock' => $comp['childLock'], 'entryHash' => $comp['entryHash'], 'writeSeq' => (int)$b['write_seq'], 'head' => hex2bin($b['bucket_head'])];
                if ($provenance === 'dual_qc_locked') {
                    $conflict = [$idx, $slotHex, $cPending, $comp['hex']];
                    break;
                }
                $incQcRev = lock_max_valid_qc_rev_for_conflict($e, $qcs, $histComms, $a32, $q, $originRev, $currentRev);
                $bestRivalQcRev = null;
                if (!empty($qcs)) {
                    foreach ($parsedGroup as $cand) {
                        if ($cand['entryHash'] === $e['entryHash']) continue;
                        $rRev = lock_max_valid_qc_rev_for_conflict($cand, $qcs, $histComms, $a32, $q, $originRev, $currentRev);
                        if ($rRev !== null && ($bestRivalQcRev === null || $rRev > $bestRivalQcRev)) {
                            $bestRivalQcRev = $rRev;
                        }
                    }
                }
                if ($incQcRev !== null && $bestRivalQcRev !== null && $incQcRev === $bestRivalQcRev) {
                    if (!$alreadyPresent) {
                        $parsedGroup[] = $e;
                        usort($parsedGroup, static fn($x, $y) => strcmp($x['entryHash'], $y['entryHash']));
                        $fileHexC = hash('sha256', 'HUMOCO_SYNC_FILE_V1' . $e['slot'] . $keys['pk32']);
                        $conflictRewrite[$slotHex] = ["{$slotDir}/{$fileHexC}.lock", $parsedGroup[0]['wire']];
                    }
                    $b['conflicts'][$slotHex] = [
                        'origin_rev' => $originRev,
                        'provenance' => 'dual_qc_locked',
                        'resolved_winner' => null,
                        'entries' => array_map(static fn($x) => $x['hex'], $parsedGroup),
                    ];
                    $bucketDirty = true;
                    $conflict = [$idx, $slotHex, $cPending, $comp['hex']];
                    break;
                }
                $strictQcWin = ($resolvedWinner === null || $resolvedWinner === $eEhHex)
                    && $incQcRev !== null
                    && ($bestRivalQcRev === null || $incQcRev > $bestRivalQcRev)
                    && !$distinctRivalBlocks;
                $canPromoteSingle = ($resolvedWinner === null || $resolvedWinner === $eEhHex)
                    && count($parsedGroup) === 1
                    && $alreadyPresent
                    && !$distinctRivalBlocks
                    && (($provenance === 'descendant_quarantine' && (($matchedParentHashHex !== null && $parentFromConflict) || $strictQcWin))
                        || ($provenance === 'root_conflict' && $strictQcWin));
                if ($canPromoteSingle) {
                    unset($b['conflicts'][$slotHex]);
                    $fileHex = hash('sha256', 'HUMOCO_SYNC_FILE_V1' . $e['slot'] . $keys['pk32']);
                    $slotPath = "{$slotDir}/{$fileHex}.lock";
                    $conflictRewrite[$slotHex] = [$slotPath, $e['wire']];
                    $b['slots'][$slotHex] = $fileHex;
                    if ($matchedParentHashHex !== null) {
                        $b['output_claims']["{$matchedParentHashHex}:{$e['ob']}"] = $slotHex;
                        $batchClaims["{$matchedParentHashHex}:{$e['ob']}"] = $slotHex;
                    }
                    $b['write_seq'] = (int)$b['write_seq'] + 1;
                    $b['bucket_head'] = hash('sha256', 'HUMOCO_BUCKET_STEP_V1' . hex2bin($b['bucket_head']) . pack('P', (int)$b['write_seq']) . $e['slot'] . $e['entryHash']);
                    $bucketDirty = true;
                    $batchAcc[$slotHex] = $e;
                    $batchPromotedFromConflict[$slotHex] = true;
                    $pending[] = ['kind' => 'first_write', 'slot' => $e['slot'], 'childLock' => $e['childLock'], 'entryHash' => $e['entryHash'], 'writeSeq' => (int)$b['write_seq'], 'head' => hex2bin($b['bucket_head'])];
                    continue;
                }
                if ($strictQcWin) {
                    if (!$alreadyPresent) {
                        $parsedGroup[] = $e;
                        usort($parsedGroup, static fn($x, $y) => strcmp($x['entryHash'], $y['entryHash']));
                        $fileHexC = hash('sha256', 'HUMOCO_SYNC_FILE_V1' . $e['slot'] . $keys['pk32']);
                        $conflictRewrite[$slotHex] = ["{$slotDir}/{$fileHexC}.lock", $parsedGroup[0]['wire']];
                    }
                    if (!$alreadyPresent || $resolvedWinner === null) {
                        $b['conflicts'][$slotHex] = [
                            'origin_rev' => $originRev,
                            'provenance' => $provenance,
                            'resolved_winner' => $eEhHex,
                            'entries' => array_map(static fn($x) => $x['hex'], $parsedGroup),
                        ];
                        $bucketDirty = true;
                    }
                    if ($matchedParentHashHex !== null) {
                        $b['output_claims']["{$matchedParentHashHex}:{$e['ob']}"] = $slotHex;
                        $bucketDirty = true;
                        if ($idx + 1 < count($entries)) $batchClaims["{$matchedParentHashHex}:{$e['ob']}"] = $slotHex;
                    }
                    if ($idx + 1 < count($entries)) {
                        $pending[] = $cPending;
                        $batchAcc[$slotHex] = $e;
                        $batchPromotedFromConflict[$slotHex] = true;
                        continue;
                    }
                }
                $conflict = [$idx, $slotHex, $cPending, $comp['hex']];
                break;
            }
            if (isset($batchAcc[$slotHex])) {
                $stored = $batchAcc[$slotHex];
                if ($stored['idBytes'] === $e['idBytes']) {
                    if ($matchedParentHashHex !== null) $batchClaims["{$matchedParentHashHex}:{$e['ob']}"] = $slotHex;
                    $pending[] = ['kind' => 'first_write', 'slot' => $stored['slot'], 'childLock' => $stored['childLock'], 'entryHash' => $e['entryHash'], 'writeSeq' => (int)$b['write_seq'], 'head' => hex2bin($b['bucket_head'])];
                } else {
                    $conflict = [$idx, $slotHex, ['kind' => 'conflict_seen', 'slot' => $stored['slot'], 'childLock' => $stored['childLock'], 'entryHash' => $stored['entryHash'], 'writeSeq' => (int)$b['write_seq'], 'head' => hex2bin($b['bucket_head'])], $stored['hex']];
                    break;
                }
                continue;
            }
            $fileHex = hash('sha256', 'HUMOCO_SYNC_FILE_V1' . $e['slot'] . $keys['pk32']);
            $slotPath = "{$slotDir}/{$fileHex}.lock";
            clearstatcache(true, $slotPath);
            if (isset($b['slots'][$slotHex]) || is_file($slotPath)) {
                $disk = @file_get_contents($slotPath);
                $stored = ($disk !== false && strlen($disk) === LOCK_ENTRY_WIRE_LEN) ? lock_parse_entry(bin2hex($disk)) : null;
                if ($stored === null) lock_fail(500, 'Read-back verification failed');
                if ($stored['idBytes'] === $e['idBytes']) {
                    if (!isset($b['slots'][$slotHex])) {
                        $b['slots'][$slotHex] = $fileHex;
                        if ($matchedParentHashHex !== null) $b['output_claims']["{$matchedParentHashHex}:{$e['ob']}"] = $slotHex;
                        $addedInodes++; $b['write_seq'] = (int)$b['write_seq'] + 1;
                        $b['bucket_head'] = hash('sha256', 'HUMOCO_BUCKET_STEP_V1' . hex2bin($b['bucket_head']) . pack('P', (int)$b['write_seq']) . $e['slot'] . $e['entryHash']);
                    }
                    if ($matchedParentHashHex !== null) $batchClaims["{$matchedParentHashHex}:{$e['ob']}"] = $slotHex;
                    $batchAcc[$slotHex] = $stored;
                    $pending[] = ['kind' => 'first_write', 'slot' => $stored['slot'], 'childLock' => $stored['childLock'], 'entryHash' => $e['entryHash'], 'writeSeq' => (int)$b['write_seq'], 'head' => hex2bin($b['bucket_head'])];
                } else {
                    $cPending = ['kind' => 'conflict_seen', 'slot' => $stored['slot'], 'childLock' => $stored['childLock'], 'entryHash' => $stored['entryHash'], 'writeSeq' => (int)$b['write_seq'], 'head' => hex2bin($b['bucket_head'])];
                    $storedHasQc = !empty($qcs) && lock_has_valid_qc($stored, $qcs, $activeComm, $a32, $q, $currentRev);
                    if (!$storedHasQc && !empty($qcs) && lock_has_valid_qc($e, $qcs, $activeComm, $a32, $q, $currentRev)) {
                        $grp = [$stored, $e];
                        usort($grp, static fn($x, $y) => strcmp($x['entryHash'], $y['entryHash']));
                        $b['conflicts'][$slotHex] = [
                            'origin_rev' => $currentRev,
                            'provenance' => 'root_conflict',
                            'resolved_winner' => bin2hex($e['entryHash']),
                            'entries' => array_map(static fn($x) => $x['hex'], $grp),
                        ];
                        unset($b['slots'][$slotHex]);
                        $conflictRewrite[$slotHex] = [$slotPath, $grp[0]['wire']];
                        $bucketDirty = true;
                        if ($matchedParentHashHex !== null) {
                            $b['output_claims']["{$matchedParentHashHex}:{$e['ob']}"] = $slotHex;
                            if ($idx + 1 < count($entries)) $batchClaims["{$matchedParentHashHex}:{$e['ob']}"] = $slotHex;
                        }
                        if ($idx + 1 < count($entries)) {
                            $pending[] = $cPending;
                            $batchAcc[$slotHex] = $e;
                            continue;
                        }
                    }
                    $conflict = [$idx, $slotHex, $cPending, $stored['hex']];
                    break;
                }
                continue;
            }
            if (count($b['slots']) + count($b['conflicts']) >= $maxBucketEntries) {
                return ['code' => 507, 'body' => ['error' => 'bucket_entry_limit_reached']];
            }
            $toWrite[] = [$slotPath, $fileHex, $e['wire']];
            $b['slots'][$slotHex] = $fileHex;
            if ($matchedParentHashHex !== null) {
                $b['output_claims']["{$matchedParentHashHex}:{$e['ob']}"] = $slotHex;
                $batchClaims["{$matchedParentHashHex}:{$e['ob']}"] = $slotHex;
            }
            $addedInodes++; $b['write_seq'] = (int)$b['write_seq'] + 1;
            $b['bucket_head'] = hash('sha256', 'HUMOCO_BUCKET_STEP_V1' . hex2bin($b['bucket_head']) . pack('P', (int)$b['write_seq']) . $e['slot'] . $e['entryHash']);
            $batchAcc[$slotHex] = $e;
            $pending[] = ['kind' => 'first_write', 'slot' => $e['slot'], 'childLock' => $e['childLock'], 'entryHash' => $e['entryHash'], 'writeSeq' => (int)$b['write_seq'], 'head' => hex2bin($b['bucket_head'])];
        }

        if ($bExisted && ($addedInodes > 0 || (int)$b['write_seq'] !== $preSeq)) {
            $curB = lock_read_json($bFile);
            if ($curB === null || (int)$curB['write_seq'] !== $preSeq || (string)$curB['bucket_head'] !== $preHead) {
                $freezeTarget = $curB ?? $b;
                $freezeTarget['freeze_state'] = ['self_frozen' => ['frozen_at' => $now, 'reason' => 'Branched bucket hash-chain detected (self-freeze)']];
                lock_write_json($bFile, $freezeTarget);
                return ['code' => 409, 'body' => ['error' => 'bucket_self_frozen', 'bucket' => $bHex]];
            }
        }

        $linkedPaths = [];
        try {
            if (!empty($toWrite)) {
                if (!is_dir($slotDir) && !mkdir($slotDir, 0755, true) && !is_dir($slotDir)) lock_fail(500, 'Failed to create slot dir');
                foreach ($toWrite as [$slotPath, $fileHex, $wireBytes]) {
                    $tmp = "{$slotDir}/.tmp.{$fileHex}." . getmypid() . '.' . bin2hex(random_bytes(4));
                    $fp = @fopen($tmp, 'xb'); if ($fp === false) lock_fail(500, 'Failed to allocate temp slot file');
                    $okW = fwrite($fp, $wireBytes) === LOCK_ENTRY_WIRE_LEN && fflush($fp) && fsync($fp); fclose($fp);
                    if (!$okW) { @unlink($tmp); lock_fail(500, 'Failed to flush temp slot file'); }
                    $linked = @link($tmp, $slotPath);
                    if (!$linked) { clearstatcache(true, $tmp); $st = @stat($tmp); if (is_array($st) && (($st['nlink'] ?? 0) >= 2)) $linked = true; }
                    @unlink($tmp);
                    if ($linked) $linkedPaths[] = $slotPath;
                    clearstatcache(true, $slotPath); $disk = @file_get_contents($slotPath);
                    if ($disk === false || strlen($disk) !== LOCK_ENTRY_WIRE_LEN) lock_fail(500, 'Read-back verification failed');
                }
            }
            if (!empty($conflictRewrite)) {
                if (!is_dir($slotDir) && !mkdir($slotDir, 0755, true) && !is_dir($slotDir)) lock_fail(500, 'Failed to create slot dir');
                foreach ($conflictRewrite as [$cPath, $cWire]) {
                    if (!lock_atomic_write($cPath, $cWire)) lock_fail(500, 'Failed to update static conflict slot');
                }
            }
            if (!$bExisted) {
                lock_write_json($bFile, $b);
                if (!file_exists($rFile)) lock_write_json($rFile, ['active_manifest' => $newManifest, 'last_creator_activity_secs' => min($now, intdiv((int)$newManifest['issued_at_ms'], 1000)), 'voted_proposals_by_rev' => [], 'vetoed_proposal_hashes' => []]);
                if (!file_exists($p['anchors'] . "/{$aHex}.bin")) lock_write_json($p['anchors'] . "/{$aHex}.bin", $newManifest);
            } elseif ($addedInodes > 0 || $bucketDirty) {
                lock_write_json($bFile, $b);
            }
        } catch (\Throwable $t) {
            foreach ($linkedPaths as $lp) @unlink($lp);
            throw $t;
        }

        if ($addedInodes > 0 || (int)$b['write_seq'] !== $preSeq) {
            $rb = lock_read_json($bFile);
            if ($rb === null || (int)$rb['write_seq'] !== (int)$b['write_seq'] || $rb['bucket_head'] !== $b['bucket_head']) {
                $b['freeze_state'] = ['self_frozen' => ['frozen_at' => $now, 'reason' => 'Bucket metadata read-back divergence (self-freeze)']];
                lock_write_json($bFile, $b);
                return ['code' => 409, 'body' => ['error' => 'bucket_self_frozen', 'bucket' => $bHex]];
            }
            if ($addedInodes > 0) lock_used_inodes_add($p, $addedInodes);
        }
        return ['code' => 200, 'retain' => $q, 'rev' => $currentRev, 'pending' => $pending, 'conflict' => $conflict];
    });

    if ($result['code'] !== 200) lock_ok($result['code'], $result['body']);
    $receipts = [];
    foreach ($result['pending'] as $pr) $receipts[] = lock_sign_receipt($keys['sk64'], $keys['pk32'], $b32, $result['retain'], $result['rev'], $rn32, $pr);
    $confDto = null;
    if ($result['conflict'] !== null) {
        [$ci, $cSlotHex, $cPend, $cWire] = $result['conflict'];
        $confDto = ['entry_index' => $ci, 'slot' => $cSlotHex, 'receipt' => lock_sign_receipt($keys['sk64'], $keys['pk32'], $b32, $result['retain'], $result['rev'], $rn32, $cPend), 'competing_entry' => $cWire];
    }
    lock_ok(200, ['status' => $confDto ? 'conflict' : 'ok', 'bucket' => $bHex, 'retain_until_quarter' => $result['retain'], 'receipts' => $receipts, 'conflict' => $confDto]);
}

function lock_run_gc(string $dataDir, int $now): array {
    $p = lock_paths($dataDir); $purgedB = 0; $purgedInodes = 0;
    foreach (glob($p['meta'] . '/buckets/*.json') ?: [] as $bf) {
        $b = lock_read_json($bf); if ($b === null) continue;
        $q = (int)($b['retain_until_quarter'] ?? 0); $thr = lock_purge_after_secs($q);
        if ($thr === null || $now < $thr) continue;
        $bHex = basename($bf, '.json'); $qStr = lock_format_quarter($q); $aHex = (string)($b['anchor_id'] ?? '');
        lock_with_lock($p['meta'] . "/buckets/{$bHex}.lockdir", static function () use ($bf, $p, $qStr, $bHex, $aHex, $now, $thr, &$purgedB, &$purgedInodes): void {
            $b2 = lock_read_json($bf); if ($b2 === null || $now < $thr) return;
            $dir = $p['locks'] . "/{$qStr}/{$bHex}"; $removed = count($b2['slots'] ?? []) + count($b2['conflicts'] ?? []);
            if (is_dir($dir)) {
                foreach (scandir($dir) ?: [] as $fn) { if ($fn !== '.' && $fn !== '..') @unlink("{$dir}/{$fn}"); }
                @rmdir($dir);
            }
            @unlink($bf);
            $a2 = (string)($b2['anchor_id'] ?? $aHex);
            if (preg_match('/\A[0-9a-f]{64}\z/', $a2) === 1) { @unlink($p['meta'] . "/rotations/{$a2}.json"); @unlink($p['anchors'] . "/{$a2}.bin"); }
            $purgedB++; $purgedInodes += $removed;
        });
        @rmdir($p['locks'] . "/{$qStr}");
    }
    if ($purgedInodes > 0) lock_used_inodes_add($p, -$purgedInodes);
    return [$purgedB, $purgedInodes];
}

function lock_normalize_etag_token(string $raw): string {
    $t = trim($raw);
    if (str_starts_with($t, 'W/')) $t = substr($t, 2);
    return trim($t, "\" \t\n\r\0\x0B");
}

function lock_serve_static(string $filePath, string $ctype, string $cacheCtrl): never {
    clearstatcache(true, $filePath);
    $bytes = is_file($filePath) ? @file_get_contents($filePath) : false;
    if ($bytes === false) { http_response_code(404); exit; }
    $rawEtag = hash('sha256', $bytes);
    $etag = '"' . $rawEtag . '"';
    header('ETag: ' . $etag); header('Cache-Control: ' . $cacheCtrl);
    if (isset($_SERVER['HTTP_IF_NONE_MATCH'])) {
        $matched = false;
        foreach (explode(',', (string)$_SERVER['HTTP_IF_NONE_MATCH']) as $part) {
            $cand = trim($part);
            if ($cand === '') continue;
            if ($cand === '*') { $matched = true; break; }
            $norm = lock_normalize_etag_token($cand);
            if ($norm !== '' && hash_equals($rawEtag, $norm)) { $matched = true; break; }
        }
        if ($matched) { http_response_code(304); exit; }
    }
    header('Content-Type: ' . $ctype); header('Content-Length: ' . strlen($bytes));
    if (strtoupper((string)($_SERVER['REQUEST_METHOD'] ?? 'GET')) === 'GET') echo $bytes;
    exit;
}

function lock_maybe_handle_cli_router(string $dataDir, string $dataDirSetting, string $configFile, bool $lockEnabled): void {
    if (PHP_SAPI !== 'cli-server') return;
    $rawPath = (string)(parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?: '/');
    $path = rawurldecode($rawPath);
    if (str_contains($path, '..') || str_contains($path, '\\') || str_contains($path, "\0")) { http_response_code(404); exit; }
    if (preg_match('#/(?:\.[^/]*|[^/]*\.tmp[^/]*|[^/]*\.lockdir[^/]*|config\.php|lock_handler\.php|lock_rotation\.php|ratelimit\.bin\.php|members\.[^/]+\.php)(?:/|\z)#', $path) === 1 || str_contains($path, '/.locks_meta/')) { http_response_code(403); exit; }
    $m = strtoupper((string)($_SERVER['REQUEST_METHOD'] ?? 'GET'));
    $baseData = trim(str_replace('\\', '/', $dataDirSetting), '/');
    if (preg_match('#^/anchors/([0-9a-f]{64})\.bin$#', $path, $mx) || ($baseData !== '' && preg_match('#^/' . preg_quote($baseData, '#') . '/anchors/([0-9a-f]{64})\.bin$#', $path, $mx))) {
        if ($m !== 'GET' && $m !== 'HEAD') { http_response_code(405); header('Allow: GET, HEAD'); exit; }
        if (!$lockEnabled) { http_response_code(404); exit; }
        lock_serve_static($dataDir . '/anchors/' . $mx[1] . '.bin', 'application/json', 'no-cache');
    }
    if ($baseData !== '' && preg_match('#^/' . preg_quote($baseData, '#') . '/locks/(\d{4}-Q[1-4])/([0-9a-f]{64})/([0-9a-f]{64})\.lock$#', $path, $lx)) {
        if ($m !== 'GET' && $m !== 'HEAD') { http_response_code(405); header('Allow: GET, HEAD'); exit; }
        if (!$lockEnabled) { http_response_code(404); exit; }
        lock_serve_static($dataDir . "/locks/{$lx[1]}/{$lx[2]}/{$lx[3]}.lock", 'application/octet-stream', 'public, max-age=31536000, immutable');
    }
    if ($baseData !== '' && preg_match('#^/' . preg_quote($baseData, '#') . '/([^/]+)$#', $path, $dx)) {
        if ($m !== 'GET' && $m !== 'HEAD') { http_response_code(405); header('Allow: GET, HEAD'); exit; }
        $fn = $dx[1];
        lock_serve_static($dataDir . '/' . $fn, str_ends_with($fn, '.json') ? 'application/json' : 'application/octet-stream', str_ends_with($fn, '.media.bin') ? 'public, max-age=60' : 'no-cache');
    }
    $docRoot = dirname($configFile);
    if ($path === '/' || $path === '/index.html') {
        if (is_file($docRoot . '/index.html')) lock_serve_static($docRoot . '/index.html', 'text/html; charset=utf-8', 'no-cache');
        http_response_code(200); exit;
    }
    if ($path === '/robots.txt') lock_serve_static($docRoot . '/robots.txt', 'text/plain; charset=utf-8', 'no-cache');
    if ($path !== '/sync.php' && $path !== '/sync') { http_response_code(404); exit; }
}

function lock_maybe_handle_request(array $config, string $configFile, string $dataDir, string $dataDirSetting, bool $disableRateLimit): void {
    if (PHP_VERSION_ID < 80100) { http_response_code(500); header('Content-Type: application/json'); echo "{\"error\":\"PHP >= 8.1 required\"}\n"; exit; }
    $cfg = lock_cfg($config);
    lock_maybe_handle_cli_router($dataDir, $dataDirSetting, $configFile, $cfg['enabled']);
    $method = strtoupper((string)($_SERVER['REQUEST_METHOD'] ?? 'GET'));
    $isLockRoute = isset($_GET['lock_selftest']) || isset($_GET['lock_delegate']) || isset($_GET['lock_ticket'])
        || isset($_GET['lock']) || isset($_GET['lock_freeze']) || isset($_GET['lock_import']) || isset($_GET['lock_commit']) || isset($_GET['__anchor']);
    if (!$isLockRoute) return;
    try {
        @ignore_user_abort(true); @set_time_limit(30);
        $p = lock_paths($dataDir);
        if (isset($_GET['__anchor'])) {
            if ($method !== 'GET' && $method !== 'HEAD') { header('Allow: GET, HEAD'); lock_fail(405, 'Method not allowed'); }
            if (!lock_ip_ratelimit_allow($p, $disableRateLimit)) { header('Retry-After: 2'); lock_fail(429, 'IP rate limit exceeded'); }
            if (!$cfg['enabled']) { http_response_code(404); exit; }
            if (!is_string($_GET['__anchor']) || preg_match('/\A([0-9a-f]{64})\.bin\z/', $_GET['__anchor'], $mx) !== 1) { http_response_code(404); exit; }
            lock_serve_static($dataDir . '/anchors/' . $mx[1] . '.bin', 'application/json', 'no-cache');
        }
        if (!$cfg['enabled']) lock_fail(404, 'Lock channel is disabled');
        if (!lock_ip_ratelimit_allow($p, $disableRateLimit)) { header('Retry-After: 2'); lock_fail(429, 'IP rate limit exceeded'); }
        $keys = lock_load_or_init_keys($dataDir);
        $adminPub = (isset($config['admin_pubkey']) && is_string($config['admin_pubkey'])) ? strtolower(trim($config['admin_pubkey'])) : '';
        $now = time();
        register_shutdown_function(static function () use ($dataDir): void {
            if (function_exists('fastcgi_finish_request')) @fastcgi_finish_request();
            elseif (random_int(1, 100) !== 1) return;
            try { lock_run_gc($dataDir, time()); } catch (\Throwable) {}
        });
        $qCount = count($_GET);
        if ($method === 'GET' && isset($_GET['lock_selftest']) && $qCount === 1) lock_ok(200, lock_read_json($p['meta'] . '/selftest.json') ?? lock_build_selftest($dataDir, $cfg, $keys, $now), true);
        if ($method === 'POST' && isset($_GET['lock_selftest']) && $qCount === 1) {
            $raw = lock_read_bounded_body(4096, 'Lock selftest payload too large');
            lock_auth_admin($adminPub, $p, 'POST_LOCK_SELFTEST', $raw, $now);
            lock_ok(200, lock_build_selftest($dataDir, $cfg, $keys, $now), true);
        }
        if ($method === 'PUT' && isset($_GET['lock_delegate']) && $qCount === 1) {
            $raw = lock_read_bounded_body(16384, 'Lock delegate payload too large');
            lock_auth_admin($adminPub, $p, 'PUT_LOCK_DELEGATE', $raw, $now);
            $del = lock_json_decode_strict($raw, $delOk);
            if (!$delOk || !is_array($del)) lock_fail(400, 'Invalid lock delegation payload');
            $wu = $del['write_url'] ?? null;
            $ru = $del['read_url'] ?? null;
            $ap = $del['admin_pub'] ?? null;
            $lp = $del['lock_pub'] ?? null;
            $ia = $del['issued_at'] ?? null;
            $sig = lock_hex_bytes($del['sig'] ?? null, 64);
            if (!is_string($ap) || !is_string($lp) || !is_string($wu) || !is_string($ru) || !is_int($ia) || $ia < 0
                || preg_match('/\A[0-9a-f]{64}\z/', $ap) !== 1 || preg_match('/\A[0-9a-f]{64}\z/', $lp) !== 1 || $sig === null) {
                lock_fail(400, 'Invalid lock delegation payload');
            }
            if ($ap !== $adminPub) {
                lock_fail(403, 'Delegation admin_pub does not match configured admin_pubkey');
            }
            if ($lp !== $keys['pkHex'] || !lock_is_valid_url($wu) || !lock_is_valid_url($ru) || $ia <= 0) {
                lock_fail(400, 'Invalid lock delegation payload');
            }
            if (!lock_verify_sig(hex2bin($adminPub), $sig, "HUMOCO-LOCK-DELEGATE-V1\n{$adminPub}\n{$keys['pkHex']}\n{$wu}\n{$ru}\n{$ia}")) lock_fail(401, 'Invalid lock delegation signature');
            $cleanDel = ['admin_pub' => $ap, 'lock_pub' => $lp, 'write_url' => $wu, 'read_url' => $ru, 'issued_at' => $ia, 'sig' => $del['sig']];
            lock_write_json($p['meta'] . '/delegation.json', $cleanDel);
            lock_ok(200, $cleanDel);
        }
        if ($method === 'POST' && isset($_GET['lock_ticket']) && $qCount === 1) lock_handle_ticket($cfg, $keys, $configFile, $dataDir, $adminPub, $now);
        if ($method === 'POST' && isset($_GET['lock']) && $qCount === 1) lock_handle_batch($cfg, $keys, $dataDir, $now);
        if (isset($_GET['lock_freeze']) || isset($_GET['lock_import']) || isset($_GET['lock_commit'])) {
            require_once __DIR__ . '/lock_rotation.php';
            if ($method === 'GET' && isset($_GET['lock_freeze']) && $qCount === 2 && isset($_GET['anchor_id'])) lock_handle_freeze($method, $cfg, $keys, $dataDir, $now);
            if ($method === 'POST' && isset($_GET['lock_freeze']) && $qCount === 1) lock_handle_freeze($method, $cfg, $keys, $dataDir, $now);
            if ($method === 'POST' && isset($_GET['lock_import']) && $qCount === 1) lock_handle_import($cfg, $keys, $dataDir, $now);
            if ($method === 'POST' && isset($_GET['lock_commit']) && $qCount === 1) lock_handle_commit($cfg, $keys, $dataDir, $now);
        }
        header('Allow: GET, HEAD, PUT, DELETE, POST');
        lock_fail(405, 'Method Not Allowed');
    } catch (LockAbort $e) {
        http_response_code($e->status); header('Content-Type: application/json; charset=utf-8'); header('Cache-Control: no-store');
        echo json_encode(array_merge(['error' => $e->getMessage()], $e->extra), JSON_UNESCAPED_SLASHES) . "\n";
        exit;
    }
}

if (PHP_SAPI === 'cli' && realpath($_SERVER['SCRIPT_FILENAME'] ?? '') === __FILE__) {
    $opts = getopt('', ['gc', 'config:', 'now:']);
    if (isset($opts['gc'])) {
        $cfgFile = (string)($opts['config'] ?? (__DIR__ . '/config.php'));
        $cfg = require $cfgFile;
        $dd = (string)($cfg['data_dir'] ?? 'data');
        $dir = ($dd !== '' && ($dd[0] === '/' || $dd[0] === '\\')) ? $dd : (dirname($cfgFile) . '/' . $dd);
        [$pb, $pi] = lock_run_gc($dir, isset($opts['now']) ? (int)$opts['now'] : time());
        echo "purged_buckets={$pb} purged_inodes={$pi}\n";
    }
}
