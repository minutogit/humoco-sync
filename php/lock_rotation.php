<?php
/**
 * HuMoCo Lock Committee 3-Phase Rotation & Union Import Handler (SPEC.md Section 7, Concept Section 5.4).
 * Loaded lazily by lock_handler.php only when ?lock_freeze, ?lock_import, or ?lock_commit is called.
 */

function lock_is_pure_committee_growth(array $prev, array $prop): bool {
    $prevSrvs = $prev['servers'] ?? [];
    $newSrvs = $prop['new_servers'] ?? [];
    if (!is_array($prevSrvs) || !is_array($newSrvs) || count($newSrvs) <= count($prevSrvs)) {
        return false;
    }
    if ((int)($prop['new_threshold'] ?? 0) < (int)($prev['threshold'] ?? 0)) {
        return false;
    }
    $gCnt = count($prev['authority']['cosigner_mig_pubs'] ?? []);
    $newSet = [];
    foreach ($newSrvs as $s) {
        $enc = is_array($s) ? lock_encode_server($s, $gCnt) : null;
        if ($enc === null) return false;
        $newSet[$enc] = true;
    }
    foreach ($prevSrvs as $s) {
        $enc = is_array($s) ? lock_encode_server($s, $gCnt) : null;
        if ($enc === null || !isset($newSet[$enc])) return false;
    }
    return true;
}

function lock_effective_timelock_secs(array $cfg, array $activeManifest, array $prop): int {
    $isCreator = (($prop['initiator']['kind'] ?? '') === 'creator');
    if (!$isCreator) {
        return (int)$cfg['proposal_timelock_secs'];
    }
    $cosignerCount = count($activeManifest['authority']['cosigner_mig_pubs'] ?? []);
    if ($cosignerCount === 0) {
        return lock_is_pure_committee_growth($activeManifest, $prop) ? 0 : (int)$cfg['proposal_timelock_secs'];
    }
    $signedIndices = [];
    foreach ($prop['cosigner_cosigs'] ?? [] as $cs) {
        if (is_array($cs) && is_int($cs['cosigner_index'] ?? null)) {
            $signedIndices[$cs['cosigner_index']] = true;
        }
    }
    for ($idx = 0; $idx < $cosignerCount; $idx++) {
        if (!isset($signedIndices[$idx])) {
            return (int)$cfg['proposal_timelock_secs'];
        }
    }
    return 0;
}

function lock_encode_server_list(array $list, int $gCount): ?string {
    $out = '';
    foreach ($list as $s) {
        $enc = is_array($s) ? lock_encode_server($s, $gCount) : null;
        if ($enc === null) return null;
        $out .= pack('N', strlen($enc)) . $enc;
    }
    return $out;
}

function lock_proposal_digest(array $prop): ?string {
    $aid = lock_hex_bytes($prop['anchor_id'] ?? null, 32);
    $fromRev = $prop['from_rev'] ?? null; $toRev = $prop['to_rev'] ?? null;
    $newThr = $prop['new_threshold'] ?? null; $retQ = $prop['retain_until_quarter'] ?? null;
    $propAt = $prop['proposed_at'] ?? null;
    if ($aid === null || !is_int($fromRev) || $fromRev < 1 || !is_int($toRev) || $toRev < 2
        || !is_int($newThr) || $newThr < 1 || $newThr > 5
        || !is_int($retQ) || $retQ < 0 || $retQ > 65535
        || !is_int($propAt) || $propAt <= 0) return null;
    $init = $prop['initiator'] ?? null;
    if (!is_array($init)) return null;
    $k = $init['kind'] ?? null;
    if ($k === 'creator') $initBytes = "\x00";
    elseif ($k === 'cosigner' && is_int($init['cosigner_index'] ?? null) && $init['cosigner_index'] >= 0 && $init['cosigner_index'] <= 255) $initBytes = "\x01" . chr($init['cosigner_index']);
    elseif ($k === 'holder_standby') $initBytes = "\x02";
    else return null;
    $srvs = $prop['new_servers'] ?? null;
    $succs = $prop['new_successors'] ?? null;
    if (!is_array($srvs) || !is_array($succs) || !array_is_list($srvs) || !array_is_list($succs) || count($srvs) > 5 || count($succs) > 65535) return null;
    $sBin = '';
    foreach ($srvs as $s) { $e = is_array($s) ? lock_encode_server($s, 32) : null; if ($e === null) return null; $sBin .= $e; }
    $suBin = '';
    foreach ($succs as $s) { $e = is_array($s) ? lock_encode_server($s, 32) : null; if ($e === null) return null; $suBin .= $e; }
    $pre = 'HUMOCO_MIGRATION_PROP_V1' . $aid . pack('P', $fromRev) . pack('P', $toRev) . chr($newThr)
        . chr(count($srvs)) . $sBin . pack('v', count($succs)) . $suBin . pack('v', $retQ) . pack('P', $propAt) . $initBytes;
    return hash('sha256', $pre, true);
}

function lock_check_role_nomination(mixed $role, array $prev, array $prop): bool {
    $matchRole = static fn(array $list): array => array_values(array_filter($list, static fn($s) => ($s['nominated_by'] ?? null) === $role));
    $prevA = $matchRole($prev['servers']);
    $newA = $matchRole($prop['new_servers']);
    if (count($newA) > count($prevA)) return false;
    $prevSu = $matchRole($prev['successors']);
    $newSu = $matchRole($prop['new_successors']);
    $prevSet = [];
    foreach ($prevA as $s) $prevSet[$s['admin_pub'] . ':' . $s['lock_pub']] = true;
    $added = array_values(array_filter($newA, static fn($s) => !isset($prevSet[$s['admin_pub'] . ':' . $s['lock_pub']])));
    if (count($added) > count($prevSu)) return false;
    foreach ($added as $i => $s) {
        if (lock_encode_server($s, 32) !== lock_encode_server($prevSu[$i], 32)) return false;
    }
    $rem = array_slice($prevSu, count($added));
    if (lock_encode_server_list($newSu, 32) !== lock_encode_server_list($rem, 32)) return false;
    return !(count($newA) < count($prevA) && count($rem) > 0);
}

function lock_verify_proposal(array $prop, string $anchor32, array $prev): bool {
    if (($prop['anchor_id'] ?? '') !== bin2hex($anchor32)
        || !is_int($prop['from_rev'] ?? null) || $prop['from_rev'] !== ($prev['revision'] ?? 0)
        || !is_int($prop['to_rev'] ?? null) || $prop['to_rev'] !== ($prev['revision'] ?? 0) + 1
        || !is_int($prop['retain_until_quarter'] ?? null) || $prop['retain_until_quarter'] !== ($prev['retain_until_quarter'] ?? -2)
        || !is_int($prop['new_threshold'] ?? null)) return false;
    $auth = $prev['authority'] ?? null;
    $gPubs = is_array($auth) ? ($auth['cosigner_mig_pubs'] ?? null) : null;
    if (!is_array($gPubs)) return false;
    $gCnt = count($gPubs);
    $newSrvs = $prop['new_servers'] ?? null;
    $newSucc = $prop['new_successors'] ?? null;
    if (!is_array($newSrvs) || !is_array($newSucc) || !array_is_list($newSrvs) || !array_is_list($newSucc)) return false;
    $comm = lock_validate_committee($newSrvs, $prop['new_threshold']);
    if ($comm === null) return false;
    $activeMap = array_flip($comm['members']);
    $succMap = [];
    foreach ($newSrvs as $s) { if (!is_array($s) || lock_encode_server($s, $gCnt) === null) return false; }
    foreach ($newSucc as $s) {
        if (!is_array($s) || lock_encode_server($s, $gCnt) === null || isset($activeMap[$s['lock_pub']]) || isset($succMap[$s['lock_pub']])) return false;
        $succMap[$s['lock_pub']] = true;
    }
    $digest = lock_proposal_digest($prop);
    if ($digest === null) return false;
    $init = $prop['initiator'];
    if (!array_key_exists('proposer_sig', $prop) || !array_key_exists('cosigner_cosigs', $prop)) return false;
    $pSigHex = $prop['proposer_sig'];
    $cosigs = $prop['cosigner_cosigs'];
    if (!is_array($cosigs) || !array_is_list($cosigs)) return false;
    $signedG = [];
    $seenCosig = [];
    if ($init['kind'] === 'creator') {
        $sig = lock_hex_bytes($pSigHex, 64);
        $cpk = lock_hex_bytes($prev['authority']['creator_mig_pub'], 32);
        if ($sig === null || $cpk === null || !lock_verify_sig($cpk, $sig, $digest)) return false;
    } elseif ($init['kind'] === 'cosigner') {
        $gi = $init['cosigner_index'];
        $sig = lock_hex_bytes($pSigHex, 64);
        $gpk = isset($gPubs[$gi]) ? lock_hex_bytes($gPubs[$gi], 32) : null;
        if ($sig === null || $gpk === null || !lock_verify_sig($gpk, $sig, $digest)) return false;
        $signedG[$gi] = true;
    } else {
        if ($pSigHex !== null || !empty($cosigs)) return false;
        if ((int)$prop['new_threshold'] !== (int)$prev['threshold'] || count($newSrvs) !== count($prev['servers'])) return false;
        if (lock_encode_server_list($newSrvs, $gCnt) === lock_encode_server_list($prev['servers'], $gCnt)) return false;
        $pool = $prev['successors'];
        foreach ($prev['servers'] as $i => $oldS) {
            if (lock_encode_server($newSrvs[$i], $gCnt) === lock_encode_server($oldS, $gCnt)) continue;
            $pos = null;
            foreach ($pool as $pi => $cand) { if ($cand['nominated_by'] === $oldS['nominated_by']) { $pos = $pi; break; } }
            if ($pos === null) return false;
            $exp = $pool[$pos];
            array_splice($pool, $pos, 1);
            if (lock_encode_server($newSrvs[$i], $gCnt) !== lock_encode_server($exp, $gCnt)) return false;
        }
        return lock_encode_server_list($newSucc, $gCnt) === lock_encode_server_list($pool, $gCnt);
    }
    foreach ($cosigs as $cs) {
        if (!is_array($cs)) return false;
        $gi = $cs['cosigner_index'] ?? -1;
        $sig = lock_hex_bytes($cs['sig'] ?? null, 64);
        $gpk = (is_int($gi) && isset($gPubs[$gi])) ? lock_hex_bytes($gPubs[$gi], 32) : null;
        if (!is_int($gi) || isset($seenCosig[$gi]) || $sig === null || $gpk === null || !lock_verify_sig($gpk, $sig, $digest)) return false;
        $seenCosig[$gi] = true;
        $signedG[$gi] = true;
    }
    for ($gi = 0; $gi < $gCnt; $gi++) {
        if (!isset($signedG[$gi]) && !lock_check_role_nomination(['cosigner' => $gi], $prev, $prop)) return false;
    }
    if ($init['kind'] !== 'creator' && !lock_check_role_nomination('creator', $prev, $prop)) return false;
    if ((int)($prev['threshold'] ?? 0) >= 2 && (int)($prop['new_threshold'] ?? 0) < 2) {
        return false;
    }
    if ($gCnt > 0 && ($init['kind'] !== 'creator' || count($signedG) < $gCnt)) {
        if ((int)$prop['new_threshold'] !== (int)$prev['threshold']) return false;
        $pCnt = count(array_filter($prev['servers'], static fn($s) => $s['nominated_by'] === 'creator'));
        $nCnt = count(array_filter($newSrvs, static fn($s) => $s['nominated_by'] === 'creator'));
        if ($nCnt > $pCnt) return false;
        $emergencyTakeover = $init['kind'] !== 'creator'
            && count($signedG) === $gCnt
            && $nCnt === 0
            && count($newSrvs) === (int)$prev['threshold']
            && count($newSrvs) <= count($prev['servers']);
        for ($gi = 0; $gi < $gCnt; $gi++) {
            $pGCnt = count(array_filter($prev['servers'], static fn($s) => ($s['nominated_by']['cosigner'] ?? -1) === $gi));
            $nGCnt = count(array_filter($newSrvs, static fn($s) => ($s['nominated_by']['cosigner'] ?? -1) === $gi));
            if ($nGCnt > $pGCnt && !$emergencyTakeover) return false;
        }
    }
    return true;
}

function lock_verify_import_acks(array $acks, array $newComm, string $a32, string $pHash32, int $toRev, string $ish32, int $q): bool {
    if (!array_is_list($acks) || count($acks) !== count($newComm['members'])) return false;
    $aHex = bin2hex($a32);
    $pHashHex = bin2hex($pHash32);
    $ishHex = bin2hex($ish32);
    $newSet = array_flip($newComm['members']);
    $seen = [];
    foreach ($acks as $ack) {
        if (!is_array($ack)) return false;
        $lph = $ack['lock_pub'] ?? '';
        $lp = lock_hex_bytes($lph, 32);
        $sig = lock_hex_bytes($ack['sig'] ?? null, 64);
        if ($lp === null || $sig === null || !isset($newSet[$lph]) || isset($seen[$lph])
            || ($ack['anchor_id'] ?? '') !== $aHex || ($ack['proposal_hash'] ?? '') !== $pHashHex
            || ($ack['to_rev'] ?? 0) !== $toRev || ($ack['imported_state_hash'] ?? '') !== $ishHex
            || ($ack['retain_until_quarter'] ?? -1) !== $q || !is_int($ack['acked_at'] ?? null) || $ack['acked_at'] <= 0) return false;
        $dig = hash('sha256', 'HUMOCO_IMPORT_ACK_V1' . $a32 . $pHash32 . pack('P', $toRev) . $ish32 . pack('v', $q) . $lp . pack('P', $ack['acked_at']), true);
        if (!lock_verify_sig($lp, $sig, $dig)) return false;
        $seen[$lph] = true;
    }
    return true;
}

function lock_verify_manifest_chain(array $m, string $expectedAnchor32): ?array {
    $rev = $m['revision'] ?? 0;
    $chain = $m['migration_chain'] ?? null;
    $thr = $m['threshold'] ?? null;
    $issMs = $m['issued_at_ms'] ?? null;
    $retQ = $m['retain_until_quarter'] ?? null;
    $mSrvs = $m['servers'] ?? null;
    $mSuccs = $m['successors'] ?? null;
    $mAuth = $m['authority'] ?? null;
    if (!is_int($rev) || $rev < 1 || !is_int($thr) || !is_int($issMs) || $issMs <= 0
        || !is_int($retQ) || lock_decode_quarter($retQ) === null
        || !is_array($mSrvs) || !is_array($mSuccs) || !array_is_list($mSrvs) || !array_is_list($mSuccs)
        || !is_array($mAuth) || !is_array($mAuth['cosigner_mig_pubs'] ?? null) || !array_is_list($mAuth['cosigner_mig_pubs'])
        || !is_array($chain) || !array_is_list($chain) || count($chain) > LOCK_MAX_CHAIN_LEN) return null;
    if ($rev === 1) {
        if (!empty($chain) || lock_rev1_anchor_id($m) !== $expectedAnchor32) return null;
        return [lock_validate_committee($mSrvs, $thr)];
    }
    if (count($chain) !== $rev - 1 || !is_array($chain[0])) return null;
    $gen = $chain[0]['genesis_manifest'] ?? null;
    if (!is_array($gen) || lock_rev1_anchor_id($gen) !== $expectedAnchor32) return null;
    $comms = [lock_validate_committee($gen['servers'], (int)$gen['threshold'])];
    $cur = $gen;
    foreach ($chain as $idx => $cert) {
        if (!is_array($cert)) return null;
        if ($idx > 0 && ($cert['genesis_manifest'] ?? null) !== null) return null;
        $prop = $cert['proposal'] ?? null;
        $ish = lock_hex_bytes($cert['imported_state_hash'] ?? null, 32);
        $impAcks = $cert['import_acks'] ?? null;
        $commitSigs = $cert['commit_sigs'] ?? null;
        if (!is_array($prop) || $ish === null || !is_array($impAcks) || !is_array($commitSigs)
            || !array_is_list($impAcks) || !array_is_list($commitSigs)
            || ($cert['anchor_id'] ?? '') !== bin2hex($expectedAnchor32) || !lock_verify_proposal($prop, $expectedAnchor32, $cur)) return null;
        $pHash = lock_proposal_digest($prop);
        $newC = lock_validate_committee($prop['new_servers'], (int)$prop['new_threshold']);
        if ($newC === null || !lock_verify_import_acks($impAcks, $newC, $expectedAnchor32, $pHash, (int)$prop['to_rev'], $ish, (int)$prop['retain_until_quarter'])) return null;
        $prevC = $comms[count($comms) - 1];
        $prevSet = array_flip($prevC['members']);
        $cDig = hash('sha256', 'HUMOCO_MIGRATION_CERT_V1' . $expectedAnchor32 . $pHash . pack('P', $prop['to_rev']) . $ish, true);
        $cSeen = [];
        foreach ($commitSigs as $cs) {
            if (!is_array($cs)) return null;
            $lp = lock_hex_bytes($cs['lock_pub'] ?? null, 32);
            $sig = lock_hex_bytes($cs['sig'] ?? null, 64);
            if ($lp === null || $sig === null || !isset($prevSet[$cs['lock_pub']]) || isset($cSeen[$cs['lock_pub']]) || !is_int($cs['committed_at'] ?? null) || $cs['committed_at'] <= 0 || !lock_verify_sig($lp, $sig, $cDig)) return null;
            $cSeen[$cs['lock_pub']] = true;
        }
        if (count($cSeen) < $prevC['threshold']) return null;
        $cur = ['revision' => $prop['to_rev'], 'threshold' => $prop['new_threshold'], 'servers' => $prop['new_servers'], 'successors' => $prop['new_successors'], 'authority' => $cur['authority'], 'issued_at_ms' => $prop['proposed_at'] * 1000, 'retain_until_quarter' => $cur['retain_until_quarter']];
        $comms[] = $newC;
    }
    $gCnt = count($mAuth['cosigner_mig_pubs']);
    if ($cur['revision'] !== $rev || $cur['threshold'] !== $thr || lock_validate_committee($mSrvs, $thr) === null
        || $cur['issued_at_ms'] !== $issMs
        || lock_encode_server_list($cur['servers'], $gCnt) !== lock_encode_server_list($mSrvs, $gCnt)
        || lock_encode_server_list($cur['successors'], $gCnt) !== lock_encode_server_list($mSuccs, $gCnt)
        || ($cur['authority']['creator_mig_pub'] ?? '') !== ($mAuth['creator_mig_pub'] ?? '')
        || ($cur['authority']['cosigner_mig_pubs'] ?? []) !== $mAuth['cosigner_mig_pubs']
        || $cur['retain_until_quarter'] !== $retQ) return null;
    return $comms;
}

function lock_manifest_latest_creator_activity_secs(array $m): int {
    $chain = $m['migration_chain'] ?? [];
    $baseMs = ((int)($m['revision'] ?? 1) === 1 || !is_array($chain) || empty($chain))
        ? (int)$m['issued_at_ms']
        : (int)($chain[0]['genesis_manifest']['issued_at_ms'] ?? $m['issued_at_ms']);
    $latest = intdiv($baseMs, 1000);
    if (is_array($chain)) {
        foreach ($chain as $cert) {
            $prop = $cert['proposal'] ?? null;
            if (is_array($prop) && ($prop['initiator']['kind'] ?? null) === 'creator') {
                $latest = max($latest, (int)$prop['proposed_at']);
            }
        }
    }
    return $latest;
}

function lock_provenance_tag(?string $prov, int $errStatus = 400): string {
    return match ($prov) {
        'root_conflict' => "\x01",
        'descendant_quarantine' => "\x02",
        'dual_qc_locked' => "\x03",
        default => lock_fail($errStatus, 'Invalid conflict provenance'),
    };
}

function lock_freeze_state_hash(string $a32, int $fromRev, array $entries, array $conflicts): string {
    $sItems = [];
    foreach ($entries as $e) $sItems[] = [$e['slot'], $e['entryHash']];
    usort($sItems, static fn($a, $b) => strcmp($a[0], $b[0]) ?: strcmp($a[1], $b[1]));
    $cItems = [];
    foreach ($conflicts as $grpObj) {
        $oRev = $grpObj['origin_rev'] ?? 0;
        $provTag = lock_provenance_tag(is_string($grpObj['provenance'] ?? null) ? $grpObj['provenance'] : null);
        $grp = $grpObj['entries'] ?? [];
        if (!is_int($oRev) || $oRev < 1 || $oRev > $fromRev) lock_fail(400, 'Conflict group origin_rev out of bounds');
        $hs = []; $sl32 = null;
        foreach ($grp as $e) {
            $sl32 = $sl32 ?? $e['slot'];
            if ($e['slot'] !== $sl32) lock_fail(400, 'Conflict slot mismatch');
            $hs[] = $e['entryHash'];
        }
        if ($sl32 === null) lock_fail(400, 'Empty conflict group');
        usort($hs, 'strcmp');
        $cItems[] = [$sl32, $oRev, $provTag, array_values(array_unique($hs))];
    }
    usort($cItems, static fn($a, $b) => strcmp($a[0], $b[0]) ?: ($a[1] <=> $b[1]));
    for ($ci = 1; $ci < count($cItems); $ci++) {
        if ($cItems[$ci - 1][0] === $cItems[$ci][0]) lock_fail(400, 'Duplicate conflict slot in freeze state');
    }
    $pre = 'HUMOCO_FREEZE_STATE_V1' . $a32 . pack('P', $fromRev) . pack('P', count($sItems));
    foreach ($sItems as [$s, $eh]) $pre .= $s . $eh;
    $pre .= pack('P', count($cItems));
    foreach ($cItems as [$s, $oRev, $provTag, $hs]) {
        $pre .= $s . pack('P', $oRev) . $provTag . pack('P', count($hs));
        foreach ($hs as $h) $pre .= $h;
    }
    return hash('sha256', $pre, true);
}

function lock_export_snapshot(array $keys, array $p, array $b, string $bucketHex, int $fromRev, bool $perm, ?string $propHash32, int $frozenAt, ?int $expiresAt): array {
    $qStr = lock_format_quarter((int)$b['retain_until_quarter']);
    $entriesHex = []; $entries = [];
    foreach (($b['slots'] ?? []) as $fileHex) {
        $raw = @file_get_contents($p['locks'] . "/{$qStr}/{$bucketHex}/{$fileHex}.lock");
        if ($raw === false || strlen($raw) !== LOCK_ENTRY_WIRE_LEN) lock_fail(500, 'Corrupted stored lock entry');
        $h = bin2hex($raw);
        $entriesHex[] = $h;
        $entries[] = lock_parse_entry($h);
    }
    $confExports = [];
    $conflicts = [];
    foreach (array_values($b['conflicts'] ?? []) as $cg) {
        $oRev = (int)($cg['origin_rev'] ?? $fromRev);
        $prov = is_string($cg['provenance'] ?? null) ? $cg['provenance'] : lock_fail(500, 'Missing conflict provenance');
        lock_provenance_tag($prov, 500);
        $cHexes = $cg['entries'] ?? [];
        $confExports[] = ['origin_rev' => $oRev, 'provenance' => $prov, 'entries' => $cHexes];
        $conflicts[] = ['origin_rev' => $oRev, 'provenance' => $prov, 'entries' => array_map('lock_parse_entry', $cHexes)];
    }
    $a32 = hex2bin($b['anchor_id']);
    $stHash = lock_freeze_state_hash($a32, $fromRev, $entries, $conflicts);
    $brsHex = $b['bound_root_slot'] ?? null;
    $brsBytes = is_string($brsHex) && strlen($brsHex) === 64 ? ("\x01" . hex2bin($brsHex)) : "\x00";
    $snapPre = 'HUMOCO_FREEZE_SNAP_V1' . $a32 . hex2bin($bucketHex) . pack('P', $fromRev) . pack('v', (int)$b['retain_until_quarter'])
        . pack('P', (int)$b['write_seq']) . hex2bin($b['bucket_head']) . $stHash . $brsBytes . chr($perm ? 1 : 0)
        . ($propHash32 !== null ? "\x01" . $propHash32 : "\x00") . pack('P', $frozenAt) . pack('P', $expiresAt ?? 0) . $keys['pk32'];
    return [
        'snapshot' => [
            'anchor_id' => $b['anchor_id'], 'bucket' => $bucketHex, 'from_rev' => $fromRev, 'retain_until_quarter' => (int)$b['retain_until_quarter'],
            'write_seq' => (int)$b['write_seq'], 'bucket_head' => $b['bucket_head'], 'state_hash' => bin2hex($stHash), 'bound_root_slot' => $brsHex, 'permanent' => $perm,
            'proposal_hash' => $propHash32 !== null ? bin2hex($propHash32) : null, 'frozen_at' => $frozenAt, 'expires_at' => $expiresAt,
            'lock_pub' => $keys['pkHex'], 'sig' => bin2hex(lock_sign($keys['sk64'], hash('sha256', $snapPre, true))),
        ],
        'entries' => $entriesHex, 'conflicts' => $confExports,
    ];
}

function lock_restore_non_proposal_freeze_state(array $r): string|array {
    $sf = $r['self_frozen_origin'] ?? null;
    return is_array($sf) ? ['self_frozen' => $sf] : 'active';
}

function lock_manifests_share_chain_prefix(array $existing, array $incoming): bool {
    $exRev = $existing['revision'] ?? null;
    $incRev = $incoming['revision'] ?? null;
    if (!is_int($exRev) || !is_int($incRev) || $incRev < $exRev) return false;
    $exChain = $existing['migration_chain'] ?? null;
    $incChain = $incoming['migration_chain'] ?? null;
    if (!is_array($exChain) || !is_array($incChain) || count($incChain) < count($exChain)) return false;
    foreach ($exChain as $idx => $eCert) {
        $iCert = $incChain[$idx] ?? null;
        if (!is_array($eCert) || !is_array($iCert)) return false;
        $eDig = is_array($eCert['proposal'] ?? null) ? lock_proposal_digest($eCert['proposal']) : null;
        $iDig = is_array($iCert['proposal'] ?? null) ? lock_proposal_digest($iCert['proposal']) : null;
        if ($eDig === null || $iDig === null || !hash_equals($eDig, $iDig)) return false;
        if (($eCert['imported_state_hash'] ?? null) !== ($iCert['imported_state_hash'] ?? null)) return false;
    }
    return true;
}

function lock_bootstrap_anchor(array $cfg, array $keys, array $p, string $aHex, string $bHex, mixed $m, int $now, bool $allowColdBootstrap = true, bool $writeAnchorMeta = true): array {
    if ($m !== null && !is_array($m)) lock_fail(400, 'Invalid current_manifest');
    $bFile = $p['meta'] . "/buckets/{$bHex}.json";
    $rFile = $p['meta'] . "/rotations/{$aHex}.json";
    $b = lock_read_json($bFile);
    $r = lock_read_json($rFile);
    if ($b !== null && $r !== null) {
        if (lock_is_retention_expired((int)$b['retain_until_quarter'], $now)) lock_fail(410, 'retention_expired');
        if (lock_auto_expire_pre_freeze($b, $now)) lock_write_json($bFile, $b);
        return [$b, $r];
    }
    if ($b === null && !$allowColdBootstrap) lock_fail(404, 'Anchor bucket not initialized on this server');
    if (!is_array($m)) lock_fail(404, 'Anchor bucket not initialized on this server');
    $comms = lock_verify_manifest_chain($m, hex2bin($aHex));
    if ($comms === null) lock_fail(400, 'Invalid current_manifest');
    if (!in_array($keys['pkHex'], $comms[count($comms) - 1]['members'], true)) lock_fail(400, 'Server lock_pub is not a member of active manifest');
    $q = (int)$m['retain_until_quarter'];
    if (lock_is_retention_expired($q, $now)) lock_fail(410, 'retention_expired');
    if ($q > $cfg['max_retention_quarter']) lock_fail(422, 'Manifest retain_until_quarter exceeds server limit');
    if ($b === null) {
        if (lock_bucket_count($p) >= $cfg['max_buckets']) lock_fail(507, 'Lock bucket budget exhausted');
        if (lock_used_inodes_get($p) >= $cfg['max_inodes']) lock_fail(507, 'Lock inode budget exhausted');
        $b = ['anchor_id' => $aHex, 'retain_until_quarter' => $q, 'creator_mig_pub' => $m['authority']['creator_mig_pub'], 'write_seq' => 0, 'bucket_head' => hash('sha256', 'HUMOCO_BUCKET_INIT_V1' . hex2bin($bHex) . pack('v', $q)), 'bound_root_slot' => null, 'ticket_admitted' => false, 'freeze_state' => 'active', 'slots' => [], 'conflicts' => [], 'output_claims' => []];
        lock_write_json($bFile, $b);
    } elseif (lock_is_retention_expired((int)$b['retain_until_quarter'], $now)) {
        lock_fail(410, 'retention_expired');
    }
    if ($r === null) {
        $r = ['active_manifest' => $m, 'last_creator_activity_secs' => min($now, lock_manifest_latest_creator_activity_secs($m)), 'voted_proposals_by_rev' => [], 'vetoed_proposal_hashes' => []];
        if ($writeAnchorMeta) lock_write_json($rFile, $r);
    }
    if ($writeAnchorMeta && !file_exists($p['anchors'] . "/{$aHex}.bin")) lock_write_json($p['anchors'] . "/{$aHex}.bin", $m);
    return [$b, $r];
}

function lock_freeze_status(array $keys, array $p, string $aHex, int $now): array {
    $bHex = hash('sha256', 'HUMOCO_SYNC_BUCKET_V1' . hex2bin($aHex) . $keys['pk32']);
    $b = lock_read_json($p['meta'] . "/buckets/{$bHex}.json") ?? lock_fail(404, 'Lock bucket not found on this server');
    if (lock_is_retention_expired((int)$b['retain_until_quarter'], $now)) lock_fail(410, 'retention_expired');
    lock_auto_expire_pre_freeze($b, $now);
    $r = lock_read_json($p['meta'] . "/rotations/{$aHex}.json");
    $rev = (int)($r['active_manifest']['revision'] ?? 1);
    $fs = $b['freeze_state'];
    $snap = null;
    if (is_array($fs) && isset($fs['pre_proposal']) && $now < (int)$fs['pre_proposal']['expires_at']) {
        $pp = $fs['pre_proposal'];
        $snap = lock_export_snapshot($keys, $p, $b, $bHex, $rev, false, null, (int)$pp['frozen_at'], (int)$pp['expires_at']);
    } elseif (is_array($fs) && isset($fs['permanent_proposal'])) {
        $pm = $fs['permanent_proposal'];
        $snap = lock_export_snapshot($keys, $p, $b, $bHex, (int)$pm['from_rev'], true, hex2bin($pm['proposal_hash']), (int)$pm['frozen_at'], null);
    }
    $vpRec = $r['voted_proposals_by_rev'][(string)$rev] ?? null;
    return ['anchor_id' => $aHex, 'bucket' => $bHex, 'active_manifest' => $r['active_manifest'] ?? null, 'last_creator_activity_secs' => $r['last_creator_activity_secs'] ?? null, 'bucket_freeze_state' => $fs, 'voted_proposal' => $vpRec['proposal'] ?? null, 'committed_state_hash' => $vpRec['committed_state_hash'] ?? null, 'snapshot_export' => $snap];
}

function lock_handle_freeze(string $method, array $cfg, array $keys, string $dataDir, int $now): never {
    lock_check_revoked($dataDir);
    $p = lock_paths($dataDir);
    if ($method === 'GET') {
        $aHex = $_GET['anchor_id'] ?? null;
        if (!is_string($aHex) || lock_hex_bytes($aHex, 32) === null) lock_fail(400, 'Invalid anchor_id hex');
        lock_ok(200, lock_freeze_status($keys, $p, $aHex, $now));
    }
    $rawBody = lock_read_bounded_body(262144, 'Lock freeze payload too large');
    $req = lock_json_decode_strict($rawBody, $reqOk);
    if (!$reqOk || !is_array($req)) lock_fail(400, 'Invalid lock_freeze JSON');
    $act = $req['action'] ?? null;
    if (!is_string($act)) lock_fail(400, 'Invalid lock_freeze JSON');
    if ($act === 'fetch_snapshot') {
        $aHex = $req['anchor_id'] ?? null;
        if (!is_string($aHex) || lock_hex_bytes($aHex, 32) === null) lock_fail(400, 'Invalid anchor_id hex');
        lock_ok(200, lock_freeze_status($keys, $p, $aHex, $now));
    }
    if ($act === 'pre_freeze') {
        $a32 = lock_hex_bytes($req['anchor_id'] ?? null, 32) ?? lock_fail(400, 'Invalid anchor_id');
        $aHex = $req['anchor_id']; $bHex = hash('sha256', 'HUMOCO_SYNC_BUCKET_V1' . $a32 . $keys['pk32']);
        $res = lock_with_lock($p['meta'] . "/buckets/{$bHex}.lockdir", static function () use ($cfg, $keys, $p, $aHex, $bHex, $req, $now): array {
            [$b, $r] = lock_bootstrap_anchor($cfg, $keys, $p, $aHex, $bHex, $req['current_manifest'] ?? null, $now, false, false);
            $rev = (int)$r['active_manifest']['revision']; $fs = $b['freeze_state'];
            if (is_array($fs)) {
                if (isset($fs['epoch_frozen'])) lock_fail(409, 'epoch_frozen');
                if (isset($fs['permanent_proposal'])) lock_fail(409, 'proposal_frozen');
                if (isset($fs['self_frozen'])) lock_fail(409, 'Bucket is self_frozen; submit a signed Propose directly to rotate');
                if (isset($fs['pre_proposal']) && $now < (int)$fs['pre_proposal']['expires_at']) {
                    $rFile = $p['meta'] . "/rotations/{$aHex}.json";
                    if (!is_file($rFile)) lock_write_json($rFile, $r);
                    if (!is_file($p['anchors'] . "/{$aHex}.bin")) lock_write_json($p['anchors'] . "/{$aHex}.bin", $r['active_manifest']);
                    $pp = $fs['pre_proposal'];
                    return ['status' => 'pre_frozen', 'expires_at' => (int)$pp['expires_at'], 'snapshot_export' => lock_export_snapshot($keys, $p, $b, $bHex, $rev, false, null, (int)$pp['frozen_at'], (int)$pp['expires_at'])];
                }
            }
            $exp = $now + $cfg['pre_freeze_ttl_secs'];
            $b['freeze_state'] = ['pre_proposal' => ['frozen_at' => $now, 'expires_at' => $exp]];
            lock_write_json($p['meta'] . "/buckets/{$bHex}.json", $b);
            $rFile = $p['meta'] . "/rotations/{$aHex}.json";
            if (!is_file($rFile)) lock_write_json($rFile, $r);
            if (!is_file($p['anchors'] . "/{$aHex}.bin")) lock_write_json($p['anchors'] . "/{$aHex}.bin", $r['active_manifest']);
            return ['status' => 'pre_frozen', 'expires_at' => $exp, 'snapshot_export' => lock_export_snapshot($keys, $p, $b, $bHex, $rev, false, null, $now, $exp)];
        });
        lock_ok(200, $res);
    }
    if ($act === 'heartbeat') {
        $hb = $req['heartbeat'] ?? null;
        if (!is_array($hb)) lock_fail(400, 'Invalid CreatorHeartbeat');
        $a32 = lock_hex_bytes($hb['anchor_id'] ?? null, 32);
        $ts = $hb['timestamp_secs'] ?? null; $sig = lock_hex_bytes($hb['sig'] ?? null, 64);
        if ($a32 === null || !is_int($ts) || $ts <= 0 || $sig === null) lock_fail(400, 'Invalid CreatorHeartbeat');
        if ($ts > ($now + 60)) lock_fail(400, 'Heartbeat timestamp is in the future');
        $aHex = $hb['anchor_id']; $bHex = hash('sha256', 'HUMOCO_SYNC_BUCKET_V1' . $a32 . $keys['pk32']);
        $actSecs = lock_with_lock($p['meta'] . "/buckets/{$bHex}.lockdir", static function () use ($cfg, $keys, $p, $a32, $aHex, $bHex, $ts, $sig, $req, $now): int {
            $bExisting = lock_read_json($p['meta'] . "/buckets/{$bHex}.json");
            $rExisting = lock_read_json($p['meta'] . "/rotations/{$aHex}.json");
            if ($bExisting === null || $rExisting === null) {
                $m = $req['current_manifest'] ?? null;
                if (!is_array($m)) lock_fail(404, 'Anchor bucket not initialized on this server');
                $comms = lock_verify_manifest_chain($m, $a32);
                if ($comms === null) lock_fail(400, 'Invalid current_manifest');
                if (!in_array($keys['pkHex'], $comms[count($comms) - 1]['members'], true)) lock_fail(400, 'Server lock_pub is not a member of active manifest');
                if ((int)$m['retain_until_quarter'] > $cfg['max_retention_quarter']) lock_fail(422, 'Manifest retain_until_quarter exceeds server limit');
                if (!lock_verify_sig(hex2bin($m['authority']['creator_mig_pub']), $sig, hash('sha256', 'HUMOCO_CREATOR_HB_V1' . $a32 . pack('P', $ts), true))) lock_fail(401, 'Invalid CreatorHeartbeat signature');
            }
            [, $r] = lock_bootstrap_anchor($cfg, $keys, $p, $aHex, $bHex, $req['current_manifest'] ?? null, $now, true);
            if (!lock_verify_sig(hex2bin($r['active_manifest']['authority']['creator_mig_pub']), $sig, hash('sha256', 'HUMOCO_CREATOR_HB_V1' . $a32 . pack('P', $ts), true))) lock_fail(401, 'Invalid CreatorHeartbeat signature');
            $r['last_creator_activity_secs'] = max((int)$r['last_creator_activity_secs'], $ts);
            lock_write_json($p['meta'] . "/rotations/{$aHex}.json", $r);
            return (int)$r['last_creator_activity_secs'];
        });
        lock_ok(200, ['status' => 'heartbeat_recorded', 'last_creator_activity_secs' => $actSecs]);
    }
    if ($act === 'propose') {
        $prop = $req['proposal'] ?? null;
        $a32 = is_array($prop) ? lock_hex_bytes($prop['anchor_id'] ?? null, 32) : null;
        $pHash32 = is_array($prop) ? lock_proposal_digest($prop) : null;
        if ($a32 === null || $pHash32 === null) lock_fail(400, 'Invalid MigrationProposal');
        $aHex = $prop['anchor_id']; $pHashHex = bin2hex($pHash32); $bHex = hash('sha256', 'HUMOCO_SYNC_BUCKET_V1' . $a32 . $keys['pk32']);
        $res = lock_with_lock($p['meta'] . "/buckets/{$bHex}.lockdir", static function () use ($cfg, $keys, $p, $a32, $aHex, $bHex, $prop, $pHash32, $pHashHex, $req, $now): array {
            $bExisting = lock_read_json($p['meta'] . "/buckets/{$bHex}.json");
            $rExisting = lock_read_json($p['meta'] . "/rotations/{$aHex}.json");
            if ($bExisting === null || $rExisting === null) {
                $m = $req['current_manifest'] ?? null;
                if (!is_array($m)) lock_fail(404, 'Anchor bucket not initialized on this server');
                $comms = lock_verify_manifest_chain($m, $a32);
                if ($comms === null) lock_fail(400, 'Invalid current_manifest');
                if (!in_array($keys['pkHex'], $comms[count($comms) - 1]['members'], true)) lock_fail(400, 'Server lock_pub is not a member of active manifest');
                if ((int)$m['retain_until_quarter'] > $cfg['max_retention_quarter']) lock_fail(422, 'Manifest retain_until_quarter exceeds server limit');
                if ((int)$prop['from_rev'] !== (int)$m['revision']) lock_fail(409, 'Manifest revision mismatch');
                if ((int)$prop['proposed_at'] > $now + 60 || ($now - (int)$prop['proposed_at']) > 3600) lock_fail(400, 'Proposal proposed_at outside fresh 3600s submission window');
                if (!lock_verify_proposal($prop, $a32, $m)) lock_fail(400, 'Proposal validation failed');
                $initAct = min($now, lock_manifest_latest_creator_activity_secs($m));
                if ($prop['initiator']['kind'] === 'cosigner' && $now < ($initAct + $cfg['creator_inactivity_secs'])) lock_fail(403, 'Creator 30-day inactivity window has not elapsed yet');
            }
            [$b, $r] = lock_bootstrap_anchor($cfg, $keys, $p, $aHex, $bHex, $req['current_manifest'] ?? null, $now, true);
            if (is_array($b['freeze_state']) && isset($b['freeze_state']['epoch_frozen'])) lock_fail(409, 'epoch_frozen');
            if (in_array($pHashHex, $r['vetoed_proposal_hashes'] ?? [], true)) lock_fail(409, 'Proposal was previously vetoed');
            if ((int)$prop['from_rev'] !== (int)$r['active_manifest']['revision']) lock_fail(409, 'Manifest revision mismatch');
            $revKey = (string)$prop['from_rev'];
            if (isset($r['voted_proposals_by_rev'][$revKey])) {
                $vp = $r['voted_proposals_by_rev'][$revKey];
                if ($vp['proposal_hash'] !== $pHashHex) lock_fail(409, 'A conflicting proposal is already locked in voted_proposal[rev]');
                $fAt = $b['freeze_state']['permanent_proposal']['frozen_at'] ?? $vp['accepted_at'];
                return ['status' => 'proposed', 'proposal_hash' => $pHashHex, 'effective_at' => (int)$vp['effective_at'], 'snapshot_export' => lock_export_snapshot($keys, $p, $b, $bHex, (int)$prop['from_rev'], true, $pHash32, (int)$fAt, null)];
            }
            if ((int)$prop['proposed_at'] > $now + 60 || ($now - (int)$prop['proposed_at']) > 3600) lock_fail(400, 'Proposal proposed_at outside fresh 3600s submission window');
            if (!lock_verify_proposal($prop, $a32, $r['active_manifest'])) lock_fail(400, 'Proposal validation failed');
            if ($prop['initiator']['kind'] === 'cosigner' && $now < ((int)$r['last_creator_activity_secs'] + $cfg['creator_inactivity_secs'])) lock_fail(403, 'Creator 30-day inactivity window has not elapsed yet');
            if ($prop['initiator']['kind'] === 'creator') $r['last_creator_activity_secs'] = max((int)$r['last_creator_activity_secs'], $now);
            $effAt = $now + lock_effective_timelock_secs($cfg, $r['active_manifest'], $prop);
            $r['voted_proposals_by_rev'][$revKey] = ['proposal' => $prop, 'proposal_hash' => $pHashHex, 'accepted_at' => $now, 'effective_at' => $effAt, 'committed_state_hash' => null, 'committed_at' => null];
            if (is_array($b['freeze_state']) && isset($b['freeze_state']['self_frozen'])) $r['self_frozen_origin'] = $b['freeze_state']['self_frozen'];
            $b['freeze_state'] = ['permanent_proposal' => ['from_rev' => (int)$prop['from_rev'], 'proposal_hash' => $pHashHex, 'frozen_at' => $now, 'effective_at' => $effAt]];
            lock_write_json($p['meta'] . "/buckets/{$bHex}.json", $b);
            lock_write_json($p['meta'] . "/rotations/{$aHex}.json", $r);
            return ['status' => 'proposed', 'proposal_hash' => $pHashHex, 'effective_at' => $effAt, 'snapshot_export' => lock_export_snapshot($keys, $p, $b, $bHex, (int)$prop['from_rev'], true, $pHash32, $now, null)];
        });
        lock_ok(200, $res);
    }
    if ($act === 'veto') {
        $v = $req['veto'] ?? null;
        $a32 = is_array($v) ? lock_hex_bytes($v['anchor_id'] ?? null, 32) : null;
        $ph32 = is_array($v) ? lock_hex_bytes($v['proposal_hash'] ?? null, 32) : null;
        $vp32 = is_array($v) ? lock_hex_bytes($v['vetoer_pub'] ?? null, 32) : null;
        $sig = is_array($v) ? lock_hex_bytes($v['sig'] ?? null, 64) : null;
        if ($a32 === null || $ph32 === null || $vp32 === null || $sig === null || !is_int($v['from_rev'] ?? null) || $v['from_rev'] < 0 || !is_int($v['vetoed_at'] ?? null) || $v['vetoed_at'] <= 0) lock_fail(400, 'Invalid MigrationVeto');
        if ($v['vetoed_at'] > $now + 60) lock_fail(400, 'Veto timestamp is in the future');
        $aHex = $v['anchor_id']; $bHex = hash('sha256', 'HUMOCO_SYNC_BUCKET_V1' . $a32 . $keys['pk32']);
        lock_with_lock($p['meta'] . "/buckets/{$bHex}.lockdir", static function () use ($p, $v, $a32, $aHex, $bHex, $ph32, $vp32, $sig, $now): void {
            $b = lock_read_json($p['meta'] . "/buckets/{$bHex}.json"); $r = lock_read_json($p['meta'] . "/rotations/{$aHex}.json");
            if ($b === null || $r === null) lock_fail(404, 'Anchor rotation record not found');
            if (lock_is_retention_expired((int)$b['retain_until_quarter'], $now)) lock_fail(410, 'retention_expired');
            if (is_array($b['freeze_state']) && isset($b['freeze_state']['epoch_frozen'])) lock_fail(409, 'epoch_frozen');
            if ((int)$v['from_rev'] !== (int)$r['active_manifest']['revision']) lock_fail(409, 'Manifest revision mismatch');
            $revKey = (string)$v['from_rev']; $vp = $r['voted_proposals_by_rev'][$revKey] ?? null;
            if ($vp === null) lock_fail(404, 'No pending proposal in this revision');
            if ($vp['proposal_hash'] !== $v['proposal_hash']) lock_fail(409, 'Veto proposal_hash mismatch');
            if (($vp['committed_state_hash'] ?? null) !== null) lock_fail(409, 'Proposal commit already signed; veto window closed');
            if ($now >= (int)$vp['effective_at']) lock_fail(409, 'Proposal 72h timelock already expired; veto window closed');
            $auth = $r['active_manifest']['authority'];
            $isC = ($v['vetoer_pub'] === $auth['creator_mig_pub']); $gIdx = array_search($v['vetoer_pub'], $auth['cosigner_mig_pubs'], true);
            if (!$isC && $gIdx === false) lock_fail(401, 'Vetoer is not an authority in manifest');
            $pInit = $vp['proposal']['initiator'];
            if (($pInit['kind'] === 'creator' && $isC) || ($pInit['kind'] === 'cosigner' && $gIdx === $pInit['cosigner_index'])) lock_fail(401, 'Cannot veto own proposal');
            if (!lock_verify_sig($vp32, $sig, hash('sha256', 'HUMOCO_MIGRATION_VETO_V1' . $a32 . pack('P', $v['from_rev']) . $ph32 . $vp32 . pack('P', $v['vetoed_at']), true))) lock_fail(401, 'Invalid veto signature');
            if ($isC) $r['last_creator_activity_secs'] = max((int)$r['last_creator_activity_secs'], $now);
            unset($r['voted_proposals_by_rev'][$revKey]);
            if (!in_array($v['proposal_hash'], $r['vetoed_proposal_hashes'] ?? [], true)) $r['vetoed_proposal_hashes'][] = $v['proposal_hash'];
            if (is_array($b['freeze_state']) && isset($b['freeze_state']['permanent_proposal'])) $b['freeze_state'] = lock_restore_non_proposal_freeze_state($r);
            lock_write_json($p['meta'] . "/buckets/{$bHex}.json", $b);
            lock_write_json($p['meta'] . "/rotations/{$aHex}.json", $r);
        });
        lock_ok(200, ['status' => 'vetoed', 'proposal_hash' => $v['proposal_hash']]);
    }
    lock_fail(400, 'Unknown lock_freeze action');
}

function lock_previous_manifest(array $nm): ?array {
    $rev = $nm['revision'] ?? null;
    $chain = $nm['migration_chain'] ?? null;
    if (!is_int($rev) || $rev < 2 || !is_array($chain) || count($chain) !== ($rev - 1)) return null;
    $lastCert = $chain[count($chain) - 1] ?? null;
    if (!is_array($lastCert)) return null;
    $prevChain = array_slice($chain, 0, count($chain) - 1);
    if ($rev === 2) {
        $gm = $lastCert['genesis_manifest'] ?? null;
        if (!is_array($gm) || (int)($gm['revision'] ?? 0) !== 1 || !empty($gm['migration_chain'] ?? null)) return null;
        return $gm;
    }
    $prevCert = $prevChain[count($prevChain) - 1] ?? null;
    $prevProp = is_array($prevCert) ? ($prevCert['proposal'] ?? null) : null;
    if (!is_array($prevProp)) return null;
    return [
        'revision' => $rev - 1,
        'threshold' => $prevProp['new_threshold'],
        'servers' => $prevProp['new_servers'],
        'successors' => $prevProp['new_successors'],
        'authority' => $nm['authority'],
        'migration_chain' => $prevChain,
        'issued_at_ms' => (int)$prevProp['proposed_at'] * 1000,
        'retain_until_quarter' => $nm['retain_until_quarter'],
    ];
}

function lock_resolve_import_union(
    array $cfg,
    string $a32,
    string $aHex,
    array $m,
    array $prop,
    array $snaps,
    array $qcs,
    int $now,
    bool $enforceTimelock,
    int $errStatus = 400
): array {
    $histComms = lock_verify_manifest_chain($m, $a32) ?? lock_fail($errStatus, 'Invalid active_manifest chain');
    if (!lock_verify_proposal($prop, $a32, $m)) lock_fail($errStatus, 'Invalid MigrationProposal');
    if (lock_is_retention_expired((int)$prop['retain_until_quarter'], $now)) lock_fail(410, 'retention_expired');
    if ((int)$prop['retain_until_quarter'] > $cfg['max_retention_quarter']) lock_fail(422, 'Proposal retain_until_quarter exceeds server max_retention_quarter');
    $timelockSecs = lock_effective_timelock_secs($cfg, $m, $prop);
    if ($enforceTimelock && (int)$prop['proposed_at'] > ($now - $timelockSecs)) {
        lock_fail(409, 'Proposal 72h timelock has not elapsed yet');
    }

    foreach ($qcs as $qc) {
        if (!is_array($qc) || lock_hex_bytes($qc['slot'] ?? null, 32) === null || lock_hex_bytes($qc['child_lock'] ?? null, 32) === null
            || !isset($qc['receipts']) || !is_array($qc['receipts']) || !array_is_list($qc['receipts'])) lock_fail(400, 'Invalid QuorumCertificate');
        foreach ($qc['receipts'] as $r) {
            if (!is_array($r) || !in_array($r['kind'] ?? null, ['first_write', 'conflict_seen'], true)
                || lock_hex_bytes($r['lock_pub'] ?? null, 32) === null || lock_hex_bytes($r['bucket'] ?? null, 32) === null
                || lock_hex_bytes($r['slot'] ?? null, 32) === null || lock_hex_bytes($r['child_lock'] ?? null, 32) === null
                || lock_hex_bytes($r['entry_hash'] ?? null, 32) === null || lock_hex_bytes($r['bucket_head'] ?? null, 32) === null
                || lock_hex_bytes($r['recipient_nonce'] ?? null, 32) === null || lock_hex_bytes($r['sig'] ?? null, 64) === null
                || !is_int($r['retain_until_quarter'] ?? null) || $r['retain_until_quarter'] < 0 || $r['retain_until_quarter'] > 65535
                || !is_int($r['write_seq'] ?? null) || $r['write_seq'] < 0) lock_fail(400, 'Invalid QuorumCertificate receipt');
        }
    }

    $oldC = $histComms[count($histComms) - 1];
    if (count($snaps) < $oldC['threshold']) lock_fail($errStatus, 'Fewer than Q_old freeze snapshots supplied');
    $pHash32 = lock_proposal_digest($prop); $pHashHex = bin2hex($pHash32);
    $seenSrv = []; $matured = 0; $candBySlot = []; $exportOrigins = []; $exportDualQc = []; $boundRootHex = null;

    foreach ($snaps as $exp) {
        if (!is_array($exp)) lock_fail($errStatus, 'Invalid FreezeSnapshot');
        $sn = $exp['snapshot'] ?? null;
        if (!is_array($sn) || ($sn['anchor_id'] ?? '') !== $aHex || ($sn['from_rev'] ?? 0) !== $m['revision']
            || ($sn['retain_until_quarter'] ?? -1) !== $m['retain_until_quarter']
            || ($sn['permanent'] ?? null) !== true || ($sn['expires_at'] ?? null) !== null
            || !is_int($sn['write_seq'] ?? null) || $sn['write_seq'] < 0
            || !is_int($sn['frozen_at'] ?? null) || $sn['frozen_at'] <= 0
            || ($sn['proposal_hash'] ?? '') !== $pHashHex || !in_array($sn['lock_pub'] ?? '', $oldC['members'], true) || isset($seenSrv[$sn['lock_pub']])) lock_fail($errStatus, 'Invalid or duplicate FreezeSnapshot');
        $seenSrv[$sn['lock_pub']] = true;
        $slp = hex2bin($sn['lock_pub']); $sbk = lock_hex_bytes($sn['bucket'] ?? null, 32);
        $sbh = lock_hex_bytes($sn['bucket_head'] ?? null, 32); $ssh = lock_hex_bytes($sn['state_hash'] ?? null, 32); $ssig = lock_hex_bytes($sn['sig'] ?? null, 64);
        if ($sbk === null || $sbk !== hash('sha256', 'HUMOCO_SYNC_BUCKET_V1' . $a32 . $slp, true) || $sbh === null || $ssh === null || $ssig === null) lock_fail($errStatus, 'Invalid FreezeSnapshot fields');
        $sBrsRaw = $sn['bound_root_slot'] ?? null; $sBrs32 = null; $sBrsHex = null;
        if ($sBrsRaw !== null) {
            $sBrs32 = lock_hex_bytes($sBrsRaw, 32);
            if ($sBrs32 === null || $sBrs32 === str_repeat("\0", 32)) lock_fail($errStatus, 'Invalid FreezeSnapshot bound_root_slot');
            $sBrsHex = bin2hex($sBrs32);
        }
        $sBrsBytes = $sBrs32 !== null ? "\x01" . $sBrs32 : "\x00";
        if ($sBrsHex !== null) {
            if ($boundRootHex === null) $boundRootHex = $sBrsHex;
            elseif ($boundRootHex !== $sBrsHex) lock_fail($errStatus, 'Conflicting bound_root_slot across FreezeSnapshots');
        }
        $sPre = 'HUMOCO_FREEZE_SNAP_V1' . $a32 . $sbk . pack('P', $sn['from_rev']) . pack('v', $sn['retain_until_quarter']) . pack('P', $sn['write_seq']) . $sbh . $ssh . $sBrsBytes . "\x01\x01" . $pHash32 . pack('P', $sn['frozen_at']) . pack('P', 0) . $slp;
        if (!lock_verify_sig($slp, $ssig, hash('sha256', $sPre, true))) lock_fail($errStatus, 'Invalid FreezeSnapshot signature');
        if ((int)$sn['frozen_at'] <= ($now - $timelockSecs)) $matured++;

        if (!array_key_exists('entries', $exp) || !array_key_exists('conflicts', $exp)) lock_fail(400, 'Invalid FreezeSnapshot entry lists');
        $expEntries = $exp['entries']; $expConflicts = $exp['conflicts'];
        if (!is_array($expEntries) || !is_array($expConflicts) || !array_is_list($expEntries) || !array_is_list($expConflicts)) lock_fail(400, 'Invalid FreezeSnapshot entry lists');
        $parsedE = []; $parsedC = []; $slotOrigins = []; $slotDualQc = [];
        $addCand = static function (array $e) use (&$candBySlot, $cfg): void {
            $eh = $e['entryHash'];
            if (!isset($candBySlot[$eh])) {
                $candBySlot[$eh] = $e;
                return;
            }
            $reqBits = min(16, max(0, (int)$cfg['pow_base_bits']));
            $validPow = ($reqBits === 0) || (lock_zero_bits(hash('sha256', 'HUMOCO_LOCK_POW_V1' . $e['slot'] . $e['childLock'] . pack('V', $e['depth']) . $e['powNonceLe'], true)) >= $reqBits);
            if ($validPow) $candBySlot[$eh] = $e;
        };
        foreach ($expEntries as $h) { $e = is_string($h) ? lock_parse_entry($h) : null; if ($e === null) lock_fail(400, 'Corrupted snapshot entry'); $parsedE[] = $e; $addCand($e); }
        foreach ($expConflicts as $grp) {
            if (!is_array($grp) || !isset($grp['origin_rev'], $grp['provenance'], $grp['entries']) || !is_int($grp['origin_rev']) || !is_string($grp['provenance']) || !is_array($grp['entries']) || !array_is_list($grp['entries'])) lock_fail(400, 'Corrupted snapshot conflict group');
            lock_provenance_tag($grp['provenance'], 400);
            $pg = [];
            foreach ($grp['entries'] as $h) { $e = is_string($h) ? lock_parse_entry($h) : null; if ($e === null) lock_fail(400, 'Corrupted conflict entry'); $pg[] = $e; $addCand($e); }
            if (isset($pg[0])) {
                $slotOrigins[$pg[0]['slot']] = $grp['origin_rev'];
                if ($grp['provenance'] === 'dual_qc_locked') $slotDualQc[$pg[0]['slot']] = true;
            }
            $parsedC[] = ['origin_rev' => $grp['origin_rev'], 'provenance' => $grp['provenance'], 'entries' => $pg];
        }
        if (lock_freeze_state_hash($a32, (int)$sn['from_rev'], $parsedE, $parsedC) !== $ssh) lock_fail($errStatus, 'FreezeSnapshot state_hash mismatch');
        $exportOrigins[] = $slotOrigins;
        $exportDualQc[] = $slotDualQc;
    }
    if ($enforceTimelock && $matured < $oldC['threshold']) lock_fail(409, 'Proposal 72h timelock has not elapsed across Q_old freeze snapshots');

    $candList = array_values($candBySlot);
    usort($candList, static fn($a, $b) => ($a['depth'] <=> $b['depth']) ?: strcmp($a['slot'], $b['slot']) ?: strcmp($a['entryHash'], $b['entryHash']));
    $cMig32 = hex2bin($m['authority']['creator_mig_pub']); $verified = []; $matchedParents = []; $hasRootEntry = false;
    foreach ($candList as $e) {
        $slot32 = $e['slot']; $eh = $e['entryHash'];
        if ($e['depth'] === 0) {
            $hasRootEntry = true;
            if ($boundRootHex !== null && bin2hex($slot32) !== $boundRootHex) lock_fail($errStatus, 'Imported root entry violates bound_root_slot');
            if (lock_verify_entry($e, $a32, $cMig32, $cfg['pow_base_bits'], null) !== null) lock_fail($errStatus, 'Imported root entry fails verification');
        } else {
            $pHashes = [];
            foreach ($verified[$e['parentSlot']] ?? [] as $par) {
                if (lock_verify_entry($e, $a32, $cMig32, $cfg['pow_base_bits'], $par) === null) $pHashes[] = $par['entryHash'];
            }
            if (empty($pHashes)) lock_fail($errStatus, 'Imported entry fails causal verification');
            $matchedParents[$eh] = $pHashes;
        }
        $verified[$slot32][] = $e;
    }
    if ($hasRootEntry && $boundRootHex === null && !empty($m['authority']['cosigner_mig_pubs'])) lock_fail($errStatus, 'Cosigner import with root entries requires bound_root_slot');

    $q = (int)$prop['retain_until_quarter']; $activeRev = (int)$m['revision'];
    $oldN = count($oldC['members']); $oldQ = (int)$oldC['threshold'];
    $fBoth = min(max(0, 2 * $oldQ - $oldN - 1), max(0, $oldN - $oldQ));
    $slotOriginRevs = []; $inheritedDualQcSlots = [];
    foreach (array_keys($verified) as $slot32) {
        $votes = []; $dualVotes = 0;
        foreach ($exportOrigins as $idx => $so) {
            $votes[] = $so[$slot32] ?? $activeRev;
            if (!empty($exportDualQc[$idx][$slot32])) $dualVotes++;
        }
        sort($votes, SORT_NUMERIC);
        $slotOriginRevs[$slot32] = $votes[max(0, count($votes) - 1 - $fBoth)];
        if ($dualVotes > $fBoth) $inheritedDualQcSlots[$slot32] = true;
    }
    $entryHasQcAtRev = static function (array $e, int $rev) use ($histComms, $qcs, $a32, $q, $activeRev): bool {
        $commR = $histComms[$rev - 1] ?? null;
        if ($commR === null || ($rev < $activeRev && (int)$commR['threshold'] < 2)) return false;
        $slotHex = bin2hex($e['slot']); $clHex = bin2hex($e['childLock']);
        foreach ($qcs as $qc) {
            if (!is_array($qc)) lock_fail(400, 'Invalid QuorumCertificate');
            if (($qc['slot'] ?? '') === $slotHex && ($qc['child_lock'] ?? '') === $clHex && lock_qc_matches_entry($qc, $e, $commR, $a32, $q, $rev)) return true;
        }
        return false;
    };
    $postQc = []; $dualQcSlots = [];
    foreach ($verified as $slot32 => $list) {
        usort($list, static fn($a, $b) => strcmp($a['entryHash'], $b['entryHash']));
        if (count($list) === 1) { $postQc[] = $list[0]; continue; }
        if (!empty($inheritedDualQcSlots[$slot32])) {
            $dualQcSlots[$slot32] = true;
            foreach ($list as $e) $postQc[] = $e;
            continue;
        }
        $oRev = $slotOriginRevs[$slot32] ?? $activeRev;
        $winner = null; $ambig = false;
        for ($r = $activeRev; $r >= $oRev; $r--) {
            $matches = [];
            foreach ($list as $e) {
                if ($entryHasQcAtRev($e, $r)) $matches[] = $e;
            }
            if (count($matches) === 1) { $winner = $matches[0]; break; }
            if (count($matches) >= 2) { $ambig = true; $dualQcSlots[$slot32] = true; break; }
        }
        if ($winner !== null && !$ambig) $postQc[] = $winner;
        else foreach ($list as $e) $postQc[] = $e;
    }

    usort($postQc, static fn($a, $b) => ($a['depth'] <=> $b['depth']) ?: strcmp($a['slot'], $b['slot']) ?: strcmp($a['entryHash'], $b['entryHash']));

    $branchHasInheritedDualQc = [];
    $qcBranchCandidates = [];
    foreach ($postQc as $e) {
        if ($e['depth'] === 0) continue;
        $parentsForE = $matchedParents[$e['entryHash']] ?? [];
        if (!empty($inheritedDualQcSlots[$e['slot']])) {
            foreach ($parentsForE as $candPar) {
                $branchHasInheritedDualQc[$candPar . ':' . $e['ob']] = true;
            }
        }
        $oRev = $slotOriginRevs[$e['slot']] ?? $activeRev;
        $bestQcRev = null;
        for ($r = $activeRev; $r >= $oRev; $r--) {
            if ($entryHasQcAtRev($e, $r)) { $bestQcRev = $r; break; }
        }
        if ($bestQcRev !== null) {
            foreach ($parentsForE as $candPar) {
                $qcK = $candPar . ':' . $e['ob'];
                if (!isset($qcBranchCandidates[$qcK]) || $bestQcRev > $qcBranchCandidates[$qcK][0]) {
                    $qcBranchCandidates[$qcK] = [$bestQcRev, [$e['slot'] => true]];
                } elseif ($bestQcRev === $qcBranchCandidates[$qcK][0]) {
                    $qcBranchCandidates[$qcK][1][$e['slot']] = true;
                }
            }
        }
    }
    $qcBranchSlot = []; $dualQcBranches = $branchHasInheritedDualQc;
    foreach ($qcBranchCandidates as $qcK => [$bestRev, $slotSet]) {
        if (count($slotSet) === 1 && empty($branchHasInheritedDualQc[$qcK])) {
            $qcBranchSlot[$qcK] = (string)array_key_first($slotSet);
        } elseif (count($slotSet) >= 2) {
            $dualQcBranches[$qcK] = true;
        }
    }

    $liveHashes = []; $liveParents = []; $liveBySlot = []; $survivingInTopoOrder = [];
    foreach ($postQc as $e) {
        $eh = $e['entryHash'];
        if ($e['depth'] > 0) {
            $livePar = null;
            foreach ($matchedParents[$eh] ?? [] as $candPar) {
                if (!isset($liveHashes[$candPar])) continue;
                $qcK = $candPar . ':' . $e['ob'];
                if (isset($qcBranchSlot[$qcK]) && $qcBranchSlot[$qcK] !== $e['slot']) continue;
                $livePar = $candPar; break;
            }
            if ($livePar === null) continue;
            $liveParents[$eh] = $livePar;
        }
        $liveHashes[$eh] = true;
        $liveBySlot[$e['slot']][] = $e;
        $survivingInTopoOrder[] = [$e['depth'], $e['slot'], $eh];
    }

    $quarantinedEntryHashes = []; $rootConflictSlots = [];
    foreach ($liveBySlot as $slot32 => $list) {
        if (count($list) >= 2) {
            $oRev = $slotOriginRevs[$slot32] ?? $activeRev;
            $rootConflictSlots[$slot32] = true;
            foreach ($list as $e) {
                $quarantinedEntryHashes[$e['entryHash']] = $oRev;
            }
        }
    }
    $byOutputBranch = [];
    foreach ($liveBySlot as $slot32 => $list) {
        foreach ($list as $e) {
            if ($e['depth'] === 0) continue;
            $pEh = $liveParents[$e['entryHash']] ?? null;
            if ($pEh === null) continue;
            $byOutputBranch[$pEh . ':' . $e['ob']][$slot32][] = $e['entryHash'];
        }
    }
    foreach ($byOutputBranch as $branchKey => $slotMap) {
        if (count($slotMap) >= 2) {
            $groupOrigin = $activeRev;
            foreach (array_keys($slotMap) as $compSlot) {
                $groupOrigin = min($groupOrigin, $slotOriginRevs[$compSlot] ?? $activeRev);
                $rootConflictSlots[$compSlot] = true;
                if (!empty($dualQcBranches[$branchKey])) {
                    $dualQcSlots[$compSlot] = true;
                }
            }
            foreach ($slotMap as $ehList) {
                foreach ($ehList as $eh) {
                    if (!isset($quarantinedEntryHashes[$eh]) || $groupOrigin < $quarantinedEntryHashes[$eh]) {
                        $quarantinedEntryHashes[$eh] = $groupOrigin;
                    }
                }
            }
        }
    }
    foreach ($survivingInTopoOrder as [$eDepth, $slot32, $eh]) {
        if ($eDepth === 0) continue;
        $pEh = $liveParents[$eh] ?? null;
        if ($pEh === null) continue;
        $parentRev = $quarantinedEntryHashes[$pEh] ?? null;
        if ($parentRev === null) continue;
        $slotOrigin = $slotOriginRevs[$slot32] ?? $activeRev;
        $propRev = min($parentRev, $slotOrigin);
        foreach ($liveBySlot[$slot32] ?? [] as $sib) {
            $sibEh = $sib['entryHash'];
            if (!isset($quarantinedEntryHashes[$sibEh]) || $propRev < $quarantinedEntryHashes[$sibEh]) {
                $quarantinedEntryHashes[$sibEh] = $propRev;
            }
        }
    }

    $slotsResolved = []; $outClaims = [];
    ksort($liveBySlot, SORT_STRING);
    foreach ($liveBySlot as $slot32 => $list) {
        usort($list, static fn($a, $b) => strcmp($a['entryHash'], $b['entryHash']));
        $slotQuarantineRev = null;
        foreach ($list as $e) {
            $qRev = $quarantinedEntryHashes[$e['entryHash']] ?? null;
            if ($qRev !== null && ($slotQuarantineRev === null || $qRev < $slotQuarantineRev)) {
                $slotQuarantineRev = $qRev;
            }
            if ($e['depth'] === 0) continue;
            $pEh = $liveParents[$e['entryHash']] ?? null;
            if ($pEh === null) lock_fail($errStatus, 'Imported entry parent mismatch');
            $k = bin2hex($pEh) . ':' . $e['ob']; $sH = bin2hex($e['slot']);
            if (!isset($outClaims[$k])) $outClaims[$k] = $sH;
        }
        if (count($list) === 1 && $slotQuarantineRev === null) {
            $slotsResolved[$slot32] = ['single', $list[0]];
        } else {
            $slotOrigin = $slotOriginRevs[$slot32] ?? $activeRev;
            $oRev = $slotQuarantineRev !== null ? min($slotQuarantineRev, $slotOrigin) : $slotOrigin;
            $prov = (!empty($dualQcSlots[$slot32]) && !empty($rootConflictSlots[$slot32]))
                ? 'dual_qc_locked'
                : (!empty($rootConflictSlots[$slot32]) ? 'root_conflict' : 'descendant_quarantine');
            $slotsResolved[$slot32] = ['conflict', $oRev, $prov, $list];
        }
    }

    $impBrsBytes = $boundRootHex !== null ? ("\x01" . hex2bin($boundRootHex)) : "\x00";
    $impPre = 'HUMOCO_IMPORT_STATE_V1' . $a32 . pack('P', (int)$prop['to_rev']) . $impBrsBytes . pack('P', count($slotsResolved));
    foreach ($slotsResolved as $s32 => $item) {
        $impPre .= $s32;
        if ($item[0] === 'single') $impPre .= "\x01" . $item[1]['entryHash'];
        else {
            $impPre .= "\x02" . lock_provenance_tag($item[2]) . pack('P', $item[1]) . pack('P', count($item[3]));
            foreach ($item[3] as $e) $impPre .= $e['entryHash'];
        }
    }
    $impHash32 = hash('sha256', $impPre, true);
    return [
        'slotsResolved' => $slotsResolved,
        'outClaims' => $outClaims,
        'boundRootHex' => $boundRootHex,
        'impHash32' => $impHash32,
        'impHashHex' => bin2hex($impHash32),
        'q' => $q,
        'pHash32' => $pHash32,
        'pHashHex' => $pHashHex,
    ];
}

function lock_apply_import_union_to_bucket(
    array $cfg,
    array $keys,
    array $p,
    array $nm,
    array $r,
    array $union,
    string $aHex,
    string $b32,
    string $bHex,
    int $now
): string|array {
    $q = (int)$nm['retain_until_quarter']; $qStr = lock_format_quarter($q);
    $bFile = $p['meta'] . "/buckets/{$bHex}.json";
    $oldB = lock_read_json($bFile);
    if ($oldB !== null && lock_is_retention_expired((int)$oldB['retain_until_quarter'], $now)) lock_fail(410, 'retention_expired');
    $oldBrs = $oldB['bound_root_slot'] ?? null; $boundRootHex = $union['boundRootHex'];
    if ($oldBrs !== null && $boundRootHex !== null && $oldBrs !== $boundRootHex) lock_fail(409, 'Imported bound_root_slot conflicts with existing bucket bound_root_slot');
    $resolvedBoundRoot = $boundRootHex ?? $oldBrs;
    $ticketAdmitted = ($oldB !== null && !empty($oldB['ticket_admitted'])) || $resolvedBoundRoot !== null || empty($nm['authority']['cosigner_mig_pubs']);
    if ($oldB === null && lock_bucket_count($p) >= $cfg['max_buckets']) lock_fail(507, 'Lock bucket budget exhausted');
    $slotsResolved = $union['slotsResolved'];
    $oldInodes = $oldB ? (count($oldB['slots'] ?? []) + count($oldB['conflicts'] ?? [])) : 0; $newInodes = count($slotsResolved);
    $used = max(0, lock_used_inodes_get($p) - $oldInodes);
    if ($newInodes > 0 && ($used + $newInodes) > $cfg['max_inodes'] && $oldB === null && $used >= $cfg['max_inodes']) lock_fail(507, 'Lock inode budget exhausted');
    $slotDir = $p['locks'] . "/{$qStr}/{$bHex}";
    if (!is_dir($slotDir) && !mkdir($slotDir, 0755, true) && !is_dir($slotDir)) lock_fail(500, 'Failed to create target slot dir');
    $prevSingleHashes = [];
    if ($oldB !== null) {
        foreach (($oldB['slots'] ?? []) as $prevFHex) {
            $prevWire = @file_get_contents("{$slotDir}/{$prevFHex}.lock");
            if ($prevWire !== false && strlen($prevWire) === LOCK_ENTRY_WIRE_LEN) {
                $prevSingleHashes[substr($prevWire, 5, 32)] = hash('sha256', 'HUMOCO_LOCK_ENTRY_V1' . substr($prevWire, 0, LOCK_ENTRY_ID_LEN), true);
            }
        }
        $ws = $oldB['write_seq'] ?? null;
        $bh = lock_hex_bytes($oldB['bucket_head'] ?? null, 32);
        if (!is_int($ws) || $ws < 0 || $bh === null) lock_fail(500, 'Corrupted stored bucket head state');
    } else {
        $ws = 0;
        $bh = hash('sha256', 'HUMOCO_BUCKET_INIT_V1' . $b32 . pack('v', $q), true);
    }
    $newSlots = []; $newConflicts = []; $keptFiles = [];
    foreach ($slotsResolved as $s32 => $item) {
        $sHex = bin2hex($s32);
        if ($item[0] === 'single') {
            $e = $item[1]; $fHex = hash('sha256', 'HUMOCO_SYNC_FILE_V1' . $s32 . $keys['pk32']);
            if (!lock_atomic_write("{$slotDir}/{$fHex}.lock", $e['wire'])) lock_fail(500, 'Failed to persist imported slot');
            $keptFiles["{$fHex}.lock"] = true;
            $newSlots[$sHex] = $fHex;
            if (!isset($prevSingleHashes[$s32]) || $prevSingleHashes[$s32] !== $e['entryHash']) {
                $ws++;
                $bh = hash('sha256', 'HUMOCO_BUCKET_STEP_V1' . $bh . pack('P', $ws) . $s32 . $e['entryHash'], true);
            }
        } else {
            $e0 = $item[3][0]; $fHex = hash('sha256', 'HUMOCO_SYNC_FILE_V1' . $s32 . $keys['pk32']);
            if (!lock_atomic_write("{$slotDir}/{$fHex}.lock", $e0['wire'])) lock_fail(500, 'Failed to persist conflict slot');
            $keptFiles["{$fHex}.lock"] = true;
            $newConflicts[$sHex] = [
                'origin_rev' => $item[1],
                'provenance' => $item[2],
                'resolved_winner' => null,
                'entries' => array_map(static fn($e) => $e['hex'], $item[3]),
            ];
        }
    }
    foreach (glob("{$slotDir}/*.lock") ?: [] as $oldF) {
        if (!isset($keptFiles[basename($oldF)])) @unlink($oldF);
    }
    $fState = 'active';
    if ($oldB !== null && is_array($oldB['freeze_state']) && isset($oldB['freeze_state']['self_frozen'])) {
        $fState = $oldB['freeze_state'];
    } elseif ($oldB !== null) {
        $fState = lock_restore_non_proposal_freeze_state($r);
    }
    $newBucket = ['anchor_id' => $aHex, 'retain_until_quarter' => $q, 'creator_mig_pub' => $nm['authority']['creator_mig_pub'], 'write_seq' => $ws, 'bucket_head' => bin2hex($bh), 'bound_root_slot' => $resolvedBoundRoot, 'ticket_admitted' => $ticketAdmitted, 'freeze_state' => $fState, 'slots' => $newSlots, 'conflicts' => $newConflicts, 'output_claims' => $union['outClaims']];
    lock_write_json($bFile, $newBucket);
    lock_used_inodes_add($p, $newInodes - $oldInodes);
    return $fState;
}

function lock_handle_import(array $cfg, array $keys, string $dataDir, int $now): never {
    lock_check_revoked($dataDir);
    $p = lock_paths($dataDir);
    $rawBody = lock_read_bounded_body(8388608, 'Lock import payload too large');
    $req = lock_json_decode_strict($rawBody, $reqOk);
    if (!$reqOk) lock_fail(400, 'Invalid lock_import JSON');
    $a32 = is_array($req) ? lock_hex_bytes($req['anchor_id'] ?? null, 32) : null;
    $m = is_array($req) ? ($req['active_manifest'] ?? null) : null;
    $prop = is_array($req) ? ($req['proposal'] ?? null) : null;
    $snaps = is_array($req) ? ($req['snapshots'] ?? null) : null;
    $qcs = is_array($req) ? ($req['quorum_certificates'] ?? null) : null;
    if ($a32 === null || !is_array($m) || !is_array($prop) || !is_array($snaps) || !is_array($qcs) || !array_is_list($snaps) || !array_is_list($qcs)) lock_fail(400, 'Invalid lock_import JSON');
    lock_verify_manifest_chain($m, $a32) ?? lock_fail(400, 'Invalid active_manifest chain');
    if (!lock_verify_proposal($prop, $a32, $m)) lock_fail(400, 'Invalid MigrationProposal');
    $newC = lock_validate_committee($prop['new_servers'], (int)$prop['new_threshold']);
    if ($newC === null || !in_array($keys['pkHex'], $newC['members'], true)) lock_fail(400, 'Target server lock_pub is not in proposal.new_servers');

    $aHex = $req['anchor_id'];
    $union = lock_resolve_import_union($cfg, $a32, $aHex, $m, $prop, $snaps, $qcs, $now, true, 400);
    $b32 = hash('sha256', 'HUMOCO_SYNC_BUCKET_V1' . $a32 . $keys['pk32'], true); $bHex = bin2hex($b32);
    $pHashHex = $union['pHashHex']; $pHash32 = $union['pHash32']; $impHash32 = $union['impHash32']; $impHashHex = $union['impHashHex']; $q = $union['q'];
    $slotsResolved = $union['slotsResolved']; $boundRootHex = $union['boundRootHex'];

    // Stateless read-only validation: ?lock_import performs ZERO disk writes.
    $existingR = lock_read_json($p['meta'] . "/rotations/{$aHex}.json");
    if ($existingR !== null) {
        if ((int)$prop['to_rev'] <= (int)$existingR['active_manifest']['revision']) lock_fail(409, 'Target revision has already been finalized');
        if (!lock_manifests_share_chain_prefix($existingR['active_manifest'], $m)) lock_fail(409, 'Active manifest conflicts with finalized history on this server');
        if (in_array($pHashHex, $existingR['vetoed_proposal_hashes'] ?? [], true)) lock_fail(409, 'Proposal was vetoed on this server');
    }
    $oldB = lock_read_json($p['meta'] . "/buckets/{$bHex}.json");
    if ($oldB !== null && lock_is_retention_expired((int)$oldB['retain_until_quarter'], $now)) lock_fail(410, 'retention_expired');
    $oldBrs = $oldB['bound_root_slot'] ?? null;
    if ($oldBrs !== null && $boundRootHex !== null && $oldBrs !== $boundRootHex) lock_fail(409, 'Imported bound_root_slot conflicts with existing bucket bound_root_slot');
    if ($oldB === null && lock_bucket_count($p) >= $cfg['max_buckets']) lock_fail(507, 'Lock bucket budget exhausted');
    $oldInodes = $oldB ? (count($oldB['slots'] ?? []) + count($oldB['conflicts'] ?? [])) : 0; $newInodes = count($slotsResolved);
    $used = max(0, lock_used_inodes_get($p) - $oldInodes);
    if ($newInodes > 0 && ($used + $newInodes) > $cfg['max_inodes'] && $oldB === null && $used >= $cfg['max_inodes']) lock_fail(507, 'Lock inode budget exhausted');

    $ackDig = hash('sha256', 'HUMOCO_IMPORT_ACK_V1' . $a32 . $pHash32 . pack('P', (int)$prop['to_rev']) . $impHash32 . pack('v', $q) . $keys['pk32'] . pack('P', $now), true);
    lock_ok(200, ['status' => 'imported', 'imported_slots' => count($slotsResolved), 'import_ack' => ['anchor_id' => $aHex, 'proposal_hash' => $pHashHex, 'to_rev' => (int)$prop['to_rev'], 'imported_state_hash' => $impHashHex, 'retain_until_quarter' => $q, 'lock_pub' => $keys['pkHex'], 'acked_at' => $now, 'sig' => bin2hex(lock_sign($keys['sk64'], $ackDig))]]);
}

function lock_handle_commit(array $cfg, array $keys, string $dataDir, int $now): never {
    lock_check_revoked($dataDir);
    $p = lock_paths($dataDir);
    $rawBody = lock_read_bounded_body(8388608, 'Lock commit payload too large');
    $req = lock_json_decode_strict($rawBody, $reqOk);
    if (!$reqOk || !is_array($req)) lock_fail(400, 'Invalid lock_commit JSON');
    $act = $req['action'] ?? null;
    if (!is_string($act)) lock_fail(400, 'Invalid lock_commit JSON');
    $a32 = lock_hex_bytes($req['anchor_id'] ?? null, 32) ?? lock_fail(400, 'Invalid anchor_id');
    $aHex = $req['anchor_id'];

    if ($act === 'sign_commit') {
        $prop = $req['proposal'] ?? null; $ish32 = lock_hex_bytes($req['imported_state_hash'] ?? null, 32); $acks = $req['import_acks'] ?? null;
        if (!is_array($prop) || ($prop['anchor_id'] ?? '') !== $aHex || $ish32 === null || !is_array($acks) || !array_is_list($acks)
            || !array_key_exists('proposer_sig', $prop) || !array_key_exists('cosigner_cosigs', $prop)
            || !is_array($prop['cosigner_cosigs']) || !array_is_list($prop['cosigner_cosigs'])) lock_fail(400, 'Invalid sign_commit payload');
        $pHash32 = lock_proposal_digest($prop);
        if ($pHash32 === null || lock_decode_quarter((int)$prop['retain_until_quarter']) === null) lock_fail(400, 'Invalid MigrationProposal');
        if (lock_is_retention_expired((int)$prop['retain_until_quarter'], $now)) lock_fail(410, 'retention_expired');
        $pHashHex = bin2hex($pHash32); $ishHex = bin2hex($ish32);
        $b32 = hash('sha256', 'HUMOCO_SYNC_BUCKET_V1' . $a32 . $keys['pk32'], true); $bHex = bin2hex($b32);
        $rFile = $p['meta'] . "/rotations/{$aHex}.json";

        $res = lock_with_lock($p['meta'] . "/buckets/{$bHex}.lockdir", static function () use ($cfg, $keys, $rFile, $a32, $prop, $pHash32, $pHashHex, $ish32, $ishHex, $acks, $now): array {
            $r = lock_read_json($rFile) ?? lock_fail(404, 'Anchor rotation record not found');
            $am = $r['active_manifest'];
            if ((int)$am['revision'] !== (int)$prop['from_rev']) lock_fail(409, 'Manifest revision mismatch');
            $oldC = lock_validate_committee($am['servers'], (int)$am['threshold']);
            if (!in_array($keys['pkHex'], $oldC['members'], true)) lock_fail(400, 'Server is not in previous committee');
            $revKey = (string)$prop['from_rev'];
            $vp = $r['voted_proposals_by_rev'][$revKey] ?? null;
            if ($vp === null || $vp['proposal_hash'] !== $pHashHex) lock_fail(409, 'Proposal does not match voted_proposal[rev]');
            $timelockSecs = lock_effective_timelock_secs($cfg, $am, $vp['proposal']);
            if ($timelockSecs > 0 && $now < (int)$vp['effective_at']) lock_fail(409, 'Proposal 72h timelock has not elapsed yet');
            $newC = lock_validate_committee($prop['new_servers'], (int)$prop['new_threshold']);
            if ($newC === null || !lock_verify_import_acks($acks, $newC, $a32, $pHash32, (int)$prop['to_rev'], $ish32, (int)$prop['retain_until_quarter'])) lock_fail(401, 'Invalid ImportAck');

            $lockedHash = $vp['committed_state_hash'] ?? null;
            if ($lockedHash !== null) {
                if (!hash_equals($lockedHash, $ishHex)) {
                    return ['code' => 409, 'body' => ['error' => 'commit_state_hash_conflict', 'committed_state_hash' => $lockedHash]];
                }
                $committedAt = (int)($vp['committed_at'] ?? $now);
            } else {
                $r['voted_proposals_by_rev'][$revKey]['committed_state_hash'] = $ishHex;
                $r['voted_proposals_by_rev'][$revKey]['committed_at'] = $now;
                lock_write_json($rFile, $r);
                $committedAt = $now;
            }
            $cDig = hash('sha256', 'HUMOCO_MIGRATION_CERT_V1' . $a32 . $pHash32 . pack('P', $prop['to_rev']) . $ish32, true);
            return ['code' => 200, 'body' => ['status' => 'commit_signed', 'committee_signature' => ['lock_pub' => $keys['pkHex'], 'committed_at' => $committedAt, 'sig' => bin2hex(lock_sign($keys['sk64'], $cDig))]]];
        });
        lock_ok($res['code'], $res['body']);
    }
    if ($act === 'finalize') {
        $nm = $req['new_manifest'] ?? null;
        if (!is_array($nm) || !is_int($nm['revision'] ?? null) || $nm['revision'] <= 1) lock_fail(400, 'Finalize requires migrated manifest revision >= 2');
        $impSnaps = $req['import_snapshots'] ?? [];
        $impQcs = $req['import_quorum_certificates'] ?? [];
        if (!is_array($impSnaps) || !array_is_list($impSnaps) || !is_array($impQcs) || !array_is_list($impQcs)) lock_fail(400, 'Invalid import_snapshots or import_quorum_certificates');
        $comms = lock_verify_manifest_chain($nm, $a32) ?? lock_fail(400, 'Invalid new_manifest chain');
        $inChain = false;
        foreach ($comms as $hc) { if (in_array($keys['pkHex'], $hc['members'], true)) { $inChain = true; break; } }
        if (!$inChain) lock_fail(400, 'Server lock_pub is not a member of manifest chain');
        $q = (int)$nm['retain_until_quarter'];
        if (lock_is_retention_expired($q, $now)) lock_fail(410, 'retention_expired');
        if ($q > $cfg['max_retention_quarter']) lock_fail(422, 'Manifest retain_until_quarter exceeds server limit');
        $latest = $nm['migration_chain'][count($nm['migration_chain']) - 1];
        $b32 = hash('sha256', 'HUMOCO_SYNC_BUCKET_V1' . $a32 . $keys['pk32'], true); $bHex = bin2hex($b32);
        $inNew = in_array($keys['pkHex'], $comms[count($comms) - 1]['members'], true);

        $newState = lock_with_lock($p['meta'] . "/buckets/{$bHex}.lockdir", static function () use ($cfg, $p, $keys, $nm, $a32, $aHex, $bHex, $b32, $q, $inNew, $latest, $impSnaps, $impQcs, $now) {
            $bFile = $p['meta'] . "/buckets/{$bHex}.json"; $rFile = $p['meta'] . "/rotations/{$aHex}.json";
            $existingR = lock_read_json($rFile);
            $incomingAct = min($now, lock_manifest_latest_creator_activity_secs($nm));
            if ($existingR !== null) {
                $exRev = (int)$existingR['active_manifest']['revision'];
                if ((int)$nm['revision'] < $exRev) lock_fail(409, 'Cannot downgrade active manifest revision');
                if (!lock_manifests_share_chain_prefix($existingR['active_manifest'], $nm)) lock_fail(409, 'Manifest migration_chain conflicts with finalized history on this server');
                if ((int)$nm['revision'] === $exRev) {
                    $existingB = lock_read_json($bFile);
                    if ($existingB !== null) return $existingB['freeze_state'];
                }
                $r = $existingR;
                $r['last_creator_activity_secs'] = max((int)($r['last_creator_activity_secs'] ?? 0), $incomingAct);
            } else {
                $r = ['active_manifest' => $nm, 'last_creator_activity_secs' => $incomingAct, 'voted_proposals_by_rev' => [], 'vetoed_proposal_hashes' => []];
            }

            $union = null;
            if ($inNew) {
                $prevM = lock_previous_manifest($nm) ?? lock_fail(400, 'Cannot reconstruct previous manifest from migration_chain');
                $union = lock_resolve_import_union($cfg, $a32, $aHex, $prevM, $latest['proposal'], $impSnaps, $impQcs, $now, false, 409);
                if (!hash_equals($union['impHashHex'], (string)$latest['imported_state_hash'])) {
                    lock_fail(409, 'Finalize import union hash does not match MigrationCert imported_state_hash');
                }
            }

            $r['active_manifest'] = $nm;
            if ($union !== null) {
                $newState = lock_apply_import_union_to_bucket($cfg, $keys, $p, $nm, $r, $union, $aHex, $b32, $bHex, $now);
                lock_write_json($rFile, $r);
                lock_write_json($p['anchors'] . "/{$aHex}.bin", $nm);
                return $newState;
            }

            $existingB = lock_read_json($bFile);
            if ($existingB !== null && lock_is_retention_expired((int)$existingB['retain_until_quarter'], $now)) lock_fail(410, 'retention_expired');
            if ($existingB === null && lock_bucket_count($p) >= $cfg['max_buckets']) lock_fail(507, 'Lock bucket budget exhausted');
            lock_write_json($rFile, $r);
            lock_write_json($p['anchors'] . "/{$aHex}.bin", $nm);
            $b = $existingB ?? ['anchor_id' => $aHex, 'retain_until_quarter' => $q, 'creator_mig_pub' => $nm['authority']['creator_mig_pub'], 'write_seq' => 0, 'bucket_head' => hash('sha256', 'HUMOCO_BUCKET_INIT_V1' . $b32 . pack('v', $q)), 'bound_root_slot' => null, 'ticket_admitted' => false, 'freeze_state' => 'active', 'slots' => [], 'conflicts' => [], 'output_claims' => []];
            $b['freeze_state'] = ['epoch_frozen' => ['committed_rev' => (int)$nm['revision'], 'frozen_at' => $now]];
            lock_write_json($bFile, $b);
            return $b['freeze_state'];
        });
        lock_ok(200, ['status' => 'finalized', 'revision' => (int)$nm['revision'], 'bucket_freeze_state' => $newState]);
    }
    lock_fail(400, 'Unknown lock_commit action');
}
