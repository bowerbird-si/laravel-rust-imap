#!/usr/bin/env php
<?php

declare(strict_types=1);

/**
 * Deterministic in-process scripted IMAP4rev1 server for PHP parity fixture generation.
 *
 * Listens on 127.0.0.1:0, prints {"host":"127.0.0.1","port":<port>} on stdout, and handles
 * multiple concurrent client connections (required for Folder::idle(), which clones a client).
 * All mailbox data is synthetic (example.test addresses only).
 */

$server = @stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr);
if ($server === false) {
    fwrite(STDERR, "Failed to bind mock_imapd: $errstr ($errno)\n");
    exit(1);
}
stream_set_blocking($server, false);

$addr = stream_socket_get_name($server, false);
[$host, $port] = explode(':', $addr, 2);
fwrite(STDOUT, json_encode(['host' => $host, 'port' => (int) $port]) . "\n");
fflush(STDOUT);

// Synthetic RFC 5322 messages stored in the mock server.
$msg1Header = implode("\r\n", [
    'From: Alice Example <alice@example.test>',
    'To: Bob Example <bob@example.test>',
    'Subject: =?UTF-8?Q?Quarterly_Report_Caf=C3=A9?=',
    'Date: Tue, 15 Dec 2026 10:00:00 +0000',
    'Message-ID: <msg-1@example.test>',
    'MIME-Version: 1.0',
    'Content-Type: multipart/alternative; boundary="alt-boundary-1"',
    '',
]);
$msg1Body = implode("\r\n", [
    '--alt-boundary-1',
    'Content-Type: text/plain; charset=UTF-8',
    'Content-Transfer-Encoding: 7bit',
    '',
    'Hello Bob, here is the quarterly report.',
    '--alt-boundary-1',
    'Content-Type: text/html; charset=UTF-8',
    'Content-Transfer-Encoding: 7bit',
    '',
    '<p>Hello Bob, here is the <strong>quarterly report</strong>.</p>',
    '--alt-boundary-1--',
    '',
]);

$msg2Header = implode("\r\n", [
    'From: Carol Example <carol@example.test>',
    'To: Bob Example <bob@example.test>',
    'Subject: Re: Quarterly Report',
    'Date: Tue, 15 Dec 2026 11:30:00 +0000',
    'Message-ID: <msg-2@example.test>',
    'In-Reply-To: <msg-1@example.test>',
    'References: <msg-1@example.test>',
    'X-Priority: 2',
    'MIME-Version: 1.0',
    'Content-Type: text/plain; charset=UTF-8',
    '',
]);
$msg2Body = "Thanks Alice, looks good to me.\r\n";

$msg3Header = implode("\r\n", [
    'From: Idle Sender <idle@example.test>',
    'To: Bob Example <bob@example.test>',
    'Subject: New Idle Arrival',
    'Date: Tue, 15 Dec 2026 12:00:00 +0000',
    'Message-ID: <msg-3@example.test>',
    'MIME-Version: 1.0',
    'Content-Type: text/plain; charset=UTF-8',
    '',
]);
$msg3Body = "Arrived during IMAP IDLE.\r\n";

$state = [
    'folders' => [
        'INBOX' => [
            'delimiter' => '/',
            'flags' => ['\\HasChildren', '\\Marked'],
            'subscribed' => true,
            'uidvalidity' => 1001,
            'uidnext' => 103,
            'messages' => [
                101 => [
                    'uid' => 101,
                    'flags' => ['\\Seen'],
                    'header' => $msg1Header,
                    'body' => $msg1Body,
                    'internal_date' => '15-Dec-2026 10:00:00 +0000',
                ],
                102 => [
                    'uid' => 102,
                    'flags' => ['\\Recent'],
                    'header' => $msg2Header,
                    'body' => $msg2Body,
                    'internal_date' => '15-Dec-2026 11:30:00 +0000',
                ],
            ],
        ],
        'INBOX/Archive' => [
            'delimiter' => '/',
            'flags' => ['\\HasNoChildren'],
            'subscribed' => true,
            'uidvalidity' => 1002,
            'uidnext' => 201,
            'messages' => [],
        ],
        'INBOX/Entw&APw-rfe' => [
            'delimiter' => '/',
            'flags' => ['\\HasNoChildren'],
            'subscribed' => false,
            'uidvalidity' => 1003,
            'uidnext' => 301,
            'messages' => [],
        ],
        'INBOX/Sent' => [
            'delimiter' => '/',
            'flags' => ['\\HasNoChildren'],
            'subscribed' => true,
            'uidvalidity' => 1004,
            'uidnext' => 402,
            'messages' => [
                401 => [
                    'uid' => 401,
                    'flags' => ['\\Seen'],
                    'header' => $msg2Header,
                    'body' => $msg2Body,
                    'internal_date' => '15-Dec-2026 11:30:00 +0000',
                ],
            ],
        ],
        'INBOX/Trash' => [
            'delimiter' => '/',
            'flags' => ['\\HasNoChildren'],
            'subscribed' => true,
            'uidvalidity' => 1005,
            'uidnext' => 501,
            'messages' => [],
        ],
    ],
    'idle_message' => [
        'header' => $msg3Header,
        'body' => $msg3Body,
        'flags' => ['\\Recent'],
        'internal_date' => '15-Dec-2026 12:00:00 +0000',
    ],
    'initial_folders_snapshot' => null,
];
$state['initial_folders_snapshot'] = $state['folders'];

/** @var array<int, array<string, mixed>> $clients */
$clients = [];

function write_all($sock, string $data): void
{
    $len = strlen($data);
    $written = 0;
    while ($written < $len) {
        $n = @fwrite($sock, substr($data, $written));
        if ($n === false || $n === 0) {
            return;
        }
        $written += $n;
    }
    @fflush($sock);
}

function unquote_imap(string $token): string
{
    $token = trim($token);
    if (strlen($token) >= 2 && $token[0] === '"' && $token[strlen($token) - 1] === '"') {
        $inner = substr($token, 1, -1);
        return str_replace(['\\"', '\\\\'], ['"', '\\'], $inner);
    }
    return $token;
}

function parse_tokens(string $rest): array
{
    $tokens = [];
    $len = strlen($rest);
    $i = 0;
    while ($i < $len) {
        while ($i < $len && $rest[$i] === ' ') {
            $i++;
        }
        if ($i >= $len) {
            break;
        }
        if ($rest[$i] === '"') {
            $i++;
            $buf = '';
            while ($i < $len) {
                if ($rest[$i] === '\\' && $i + 1 < $len) {
                    $buf .= $rest[$i + 1];
                    $i += 2;
                } elseif ($rest[$i] === '"') {
                    $i++;
                    break;
                } else {
                    $buf .= $rest[$i];
                    $i++;
                }
            }
            $tokens[] = $buf;
        } elseif ($rest[$i] === '(') {
            $depth = 0;
            $start = $i;
            while ($i < $len) {
                if ($rest[$i] === '(') {
                    $depth++;
                } elseif ($rest[$i] === ')') {
                    $depth--;
                    if ($depth === 0) {
                        $i++;
                        break;
                    }
                }
                $i++;
            }
            $tokens[] = substr($rest, $start, $i - $start);
        } else {
            $start = $i;
            while ($i < $len && $rest[$i] !== ' ') {
                $i++;
            }
            $tokens[] = substr($rest, $start, $i - $start);
        }
    }
    return $tokens;
}

function match_imap_pattern(string $name, string $ref, string $pattern, string $delimiter): bool
{
    $fullPattern = $ref . $pattern;
    if ($fullPattern === '*') {
        return true;
    }
    $regex = '/^';
    $len = strlen($fullPattern);
    for ($i = 0; $i < $len; $i++) {
        $ch = $fullPattern[$i];
        if ($ch === '*') {
            $regex .= '.*';
        } elseif ($ch === '%') {
            $regex .= '[^' . preg_quote($delimiter, '/') . ']*';
        } else {
            $regex .= preg_quote($ch, '/');
        }
    }
    $regex .= '$/';
    return preg_match($regex, $name) === 1;
}

function folder_messages_indexed(array $folder): array
{
    $list = [];
    $msgn = 1;
    foreach ($folder['messages'] as $uid => $msg) {
        $msg['msgn'] = $msgn++;
        $list[] = $msg;
    }
    return $list;
}

function parse_seq_set(string $setSpec, array $indexed, bool $isUid): array
{
    $selected = [];
    $maxVal = 0;
    foreach ($indexed as $m) {
        $v = $isUid ? $m['uid'] : $m['msgn'];
        if ($v > $maxVal) {
            $maxVal = $v;
        }
    }
    foreach (explode(',', $setSpec) as $part) {
        $part = trim($part);
        if ($part === '') {
            continue;
        }
        if (str_contains($part, ':')) {
            [$a, $b] = explode(':', $part, 2);
            $start = ($a === '*') ? $maxVal : (int) $a;
            $end = ($b === '*') ? $maxVal : (int) $b;
            if ($start > $end) {
                [$start, $end] = [$end, $start];
            }
            foreach ($indexed as $m) {
                $v = $isUid ? $m['uid'] : $m['msgn'];
                if ($v >= $start && $v <= $end) {
                    $selected[$m['uid']] = $m;
                }
            }
        } else {
            $target = ($part === '*') ? $maxVal : (int) $part;
            foreach ($indexed as $m) {
                $v = $isUid ? $m['uid'] : $m['msgn'];
                if ($v === $target) {
                    $selected[$m['uid']] = $m;
                }
            }
        }
    }
    return array_values($selected);
}

function handle_command(array &$client, string $line, array &$state): void
{
    $sock = $client['sock'];

    // Handle IDLE DONE
    if ($client['in_idle']) {
        if (strtoupper(trim($line)) === 'DONE') {
            $tag = $client['idle_tag'];
            $client['in_idle'] = false;
            $client['idle_tag'] = null;
            write_all($sock, "$tag OK IDLE terminated\r\n");
        }
        return;
    }

    // Handle pending XOAUTH2 error continuation
    if ($client['awaiting_xoauth_ack']) {
        $tag = $client['awaiting_xoauth_ack'];
        $client['awaiting_xoauth_ack'] = null;
        write_all($sock, "$tag NO AUTHENTICATE failed\r\n");
        return;
    }

    if (preg_match('/^(\S+)\s+(\S+)(?:\s+(.*))?$/', $line, $m) !== 1) {
        write_all($sock, "* BAD Malformed command\r\n");
        return;
    }

    $tag = $m[1];
    $cmd = strtoupper($m[2]);
    $rest = isset($m[3]) ? $m[3] : '';

    // Special reset command for deterministic session isolation between test scenarios
    if ($cmd === 'XRESET') {
        $state['folders'] = $state['initial_folders_snapshot'];
        write_all($sock, "$tag OK XRESET completed\r\n");
        return;
    }

    $isUid = false;
    if ($cmd === 'UID') {
        if (preg_match('/^(\S+)(?:\s+(.*))?$/', $rest, $um) !== 1) {
            write_all($sock, "$tag BAD Missing UID subcommand\r\n");
            return;
        }
        $isUid = true;
        $cmd = strtoupper($um[1]);
        $rest = isset($um[2]) ? $um[2] : '';
    }

    switch ($cmd) {
        case 'CAPABILITY':
            write_all($sock, "* CAPABILITY IMAP4rev1 IDLE MOVE ID QUOTA LITERAL+\r\n");
            write_all($sock, "$tag OK CAPABILITY completed\r\n");
            return;

        case 'NOOP':
            write_all($sock, "$tag OK NOOP completed\r\n");
            return;

        case 'LOGOUT':
            write_all($sock, "* BYE IMAP4rev1 mock server signing off\r\n");
            write_all($sock, "$tag OK LOGOUT completed\r\n");
            $client['close'] = true;
            return;

        case 'LOGIN':
            $tokens = parse_tokens($rest);
            $user = $tokens[0] ?? '';
            $pass = $tokens[1] ?? '';
            if ($user === 'bob@example.test' && $pass === 'secret-pass') {
                $client['authenticated'] = true;
                write_all($sock, "$tag OK LOGIN completed\r\n");
            } else {
                write_all($sock, "$tag NO [AUTHENTICATIONFAILED] Invalid credentials\r\n");
            }
            return;

        case 'AUTHENTICATE':
            $tokens = parse_tokens($rest);
            $mech = strtoupper($tokens[0] ?? '');
            $payload = isset($tokens[1]) ? base64_decode($tokens[1], true) : false;
            if ($mech === 'XOAUTH2' && $payload === "user=bob@example.test\x01auth=Bearer valid-oauth-token\x01\x01") {
                $client['authenticated'] = true;
                write_all($sock, "$tag OK AUTHENTICATE completed\r\n");
            } elseif ($mech === 'XOAUTH2') {
                $errJson = base64_encode('{"status":"400","schemes":"Bearer","scope":"https://mail.example.test/"}');
                $client['awaiting_xoauth_ack'] = $tag;
                write_all($sock, "+ $errJson\r\n");
            } else {
                write_all($sock, "$tag NO Unsupported authentication mechanism\r\n");
            }
            return;

        case 'ID':
            write_all($sock, "* ID (\"name\" \"mock-imapd\" \"version\" \"1.0.0\")\r\n");
            write_all($sock, "$tag OK ID completed\r\n");
            return;

        case 'GETQUOTA':
            $tokens = parse_tokens($rest);
            $root = $tokens[0] ?? '';
            write_all($sock, "* QUOTA \"$root\" (STORAGE 128 10240)\r\n");
            write_all($sock, "$tag OK GETQUOTA completed\r\n");
            return;

        case 'GETQUOTAROOT':
            $tokens = parse_tokens($rest);
            $box = $tokens[0] ?? 'INBOX';
            write_all($sock, "* QUOTAROOT \"$box\" \"#user/bob@example.test\"\r\n");
            write_all($sock, "* QUOTA \"#user/bob@example.test\" (STORAGE 128 10240)\r\n");
            write_all($sock, "$tag OK GETQUOTAROOT completed\r\n");
            return;

        case 'LIST':
            $tokens = parse_tokens($rest);
            $ref = $tokens[0] ?? '';
            $pattern = $tokens[1] ?? '*';
            foreach ($state['folders'] as $name => $meta) {
                if (match_imap_pattern($name, $ref, $pattern, $meta['delimiter'])) {
                    $flagsStr = implode(' ', $meta['flags']);
                    $delim = $meta['delimiter'];
                    $escapedName = str_replace(['\\', '"'], ['\\\\', '\\"'], $name);
                    write_all($sock, "* LIST ($flagsStr) \"$delim\" \"$escapedName\"\r\n");
                }
            }
            write_all($sock, "$tag OK LIST completed\r\n");
            return;

        case 'SELECT':
        case 'EXAMINE':
            $tokens = parse_tokens($rest);
            $box = $tokens[0] ?? '';
            if (!isset($state['folders'][$box])) {
                write_all($sock, "$tag NO [NONEXISTENT] Mailbox does not exist\r\n");
                return;
            }
            if ($cmd === 'SELECT') {
                $client['selected'] = $box;
            }
            $folder = $state['folders'][$box];
            $indexed = folder_messages_indexed($folder);
            $exists = count($indexed);
            $recent = 0;
            $firstUnseen = null;
            foreach ($indexed as $m) {
                if (in_array('\\Recent', $m['flags'], true)) {
                    $recent++;
                }
                if ($firstUnseen === null && !in_array('\\Seen', $m['flags'], true)) {
                    $firstUnseen = $m['msgn'];
                }
            }
            write_all($sock, "* FLAGS (\\Answered \\Flagged \\Deleted \\Seen \\Draft)\r\n");
            write_all($sock, "* $exists EXISTS\r\n");
            write_all($sock, "* $recent RECENT\r\n");
            if ($firstUnseen !== null) {
                write_all($sock, "* OK [UNSEEN $firstUnseen] First unseen\r\n");
            }
            write_all($sock, "* OK [UIDVALIDITY {$folder['uidvalidity']}] UIDs valid\r\n");
            write_all($sock, "* OK [UIDNEXT {$folder['uidnext']}] Predicted next UID\r\n");
            $mode = $cmd === 'EXAMINE' ? 'READ-ONLY' : 'READ-WRITE';
            write_all($sock, "$tag OK [$mode] $cmd completed\r\n");
            return;

        case 'STATUS':
            $tokens = parse_tokens($rest);
            $box = $tokens[0] ?? '';
            if (!isset($state['folders'][$box])) {
                write_all($sock, "$tag NO [NONEXISTENT] Mailbox does not exist\r\n");
                return;
            }
            $folder = $state['folders'][$box];
            $indexed = folder_messages_indexed($folder);
            $messages = count($indexed);
            $recent = 0;
            $unseen = 0;
            foreach ($indexed as $m) {
                if (in_array('\\Recent', $m['flags'], true)) {
                    $recent++;
                }
                if (!in_array('\\Seen', $m['flags'], true)) {
                    $unseen++;
                }
            }
            $escaped = str_replace(['\\', '"'], ['\\\\', '\\"'], $box);
            write_all(
                $sock,
                "* STATUS \"$escaped\" (MESSAGES $messages RECENT $recent UIDNEXT {$folder['uidnext']} UIDVALIDITY {$folder['uidvalidity']} UNSEEN $unseen)\r\n"
            );
            write_all($sock, "$tag OK STATUS completed\r\n");
            return;

        case 'CREATE':
            $tokens = parse_tokens($rest);
            $box = $tokens[0] ?? '';
            if (isset($state['folders'][$box])) {
                write_all($sock, "$tag NO [ALREADYEXISTS] Mailbox already exists\r\n");
                return;
            }
            $state['folders'][$box] = [
                'delimiter' => '/',
                'flags' => ['\\HasNoChildren'],
                'subscribed' => false,
                'uidvalidity' => 1100 + count($state['folders']),
                'uidnext' => 601,
                'messages' => [],
            ];
            write_all($sock, "$tag OK CREATE completed\r\n");
            return;

        case 'RENAME':
            $tokens = parse_tokens($rest);
            $old = $tokens[0] ?? '';
            $new = $tokens[1] ?? '';
            if (!isset($state['folders'][$old])) {
                write_all($sock, "$tag NO Mailbox does not exist\r\n");
                return;
            }
            $state['folders'][$new] = $state['folders'][$old];
            unset($state['folders'][$old]);
            write_all($sock, "$tag OK RENAME completed\r\n");
            return;

        case 'DELETE':
            $tokens = parse_tokens($rest);
            $box = $tokens[0] ?? '';
            if (!isset($state['folders'][$box])) {
                write_all($sock, "$tag NO Mailbox does not exist\r\n");
                return;
            }
            unset($state['folders'][$box]);
            if ($client['selected'] === $box) {
                $client['selected'] = null;
            }
            write_all($sock, "$tag OK DELETE completed\r\n");
            return;

        case 'SUBSCRIBE':
        case 'UNSUBSCRIBE':
            $tokens = parse_tokens($rest);
            $box = $tokens[0] ?? '';
            if (!isset($state['folders'][$box])) {
                write_all($sock, "$tag NO Mailbox does not exist\r\n");
                return;
            }
            $state['folders'][$box]['subscribed'] = ($cmd === 'SUBSCRIBE');
            write_all($sock, "$tag OK $cmd completed\r\n");
            return;

        case 'SEARCH':
            $box = $client['selected'];
            if ($box === null || !isset($state['folders'][$box])) {
                write_all($sock, "$tag BAD No mailbox selected\r\n");
                return;
            }
            $indexed = folder_messages_indexed($state['folders'][$box]);
            $upper = strtoupper($rest);
            $matches = [];
            foreach ($indexed as $m) {
                $matched = true;
                if (str_contains($upper, 'UNSEEN') && in_array('\\Seen', $m['flags'], true)) {
                    $matched = false;
                }
                if (preg_match('/(?:^|\s)SEEN(?:\s|$)/', $upper) === 1 && !in_array('\\Seen', $m['flags'], true)) {
                    $matched = false;
                }
                if (preg_match('/FROM\s+"([^"]+)"/i', $rest, $fm) === 1) {
                    if (stripos($m['header'], $fm[1]) === false) {
                        $matched = false;
                    }
                }
                if (preg_match('/SUBJECT\s+"([^"]+)"/i', $rest, $sm) === 1) {
                    if (stripos($m['header'], $sm[1]) === false) {
                        $matched = false;
                    }
                }
                if (preg_match('/HEADER\s+Message-ID\s+(\S+)/i', $rest, $hm) === 1) {
                    $needle = trim($hm[1], '"<>');
                    if (stripos($m['header'], $needle) === false) {
                        $matched = false;
                    }
                }
                if (preg_match('/HEADER\s+In-Reply-To\s+(\S+)/i', $rest, $hm) === 1) {
                    $needle = trim($hm[1], '"<>');
                    if (!preg_match('/In-Reply-To:\s*[^\r\n]*' . preg_quote($needle, '/') . '/i', $m['header'])) {
                        $matched = false;
                    }
                }
                if ($matched) {
                    $matches[] = $isUid ? $m['uid'] : $m['msgn'];
                }
            }
            $idsStr = count($matches) > 0 ? ' ' . implode(' ', $matches) : '';
            write_all($sock, "* SEARCH$idsStr\r\n");
            write_all($sock, "$tag OK SEARCH completed\r\n");
            return;

        case 'FETCH':
            $box = $client['selected'];
            if ($box === null || !isset($state['folders'][$box])) {
                write_all($sock, "$tag BAD No mailbox selected\r\n");
                return;
            }
            $tokens = parse_tokens($rest);
            $seqSet = $tokens[0] ?? '1:*';
            $itemsRaw = $tokens[1] ?? '(UID)';
            $itemsInner = trim($itemsRaw, '() ');
            $items = preg_split('/\s+/', $itemsInner) ?: [];
            $indexed = folder_messages_indexed($state['folders'][$box]);
            $selected = parse_seq_set($seqSet, $indexed, $isUid);

            foreach ($selected as $m) {
                $parts = [];
                $hasUid = false;
                foreach ($items as $item) {
                    $uItem = strtoupper($item);
                    if ($uItem === 'UID') {
                        $parts[] = "UID {$m['uid']}";
                        $hasUid = true;
                    } elseif ($uItem === 'FLAGS') {
                        $parts[] = 'FLAGS (' . implode(' ', $m['flags']) . ')';
                    } elseif ($uItem === 'RFC822.SIZE') {
                        $sz = strlen($m['header']) + 2 + strlen($m['body']);
                        $parts[] = "RFC822.SIZE $sz";
                    } elseif ($uItem === 'RFC822.HEADER' || $uItem === 'BODY.PEEK[HEADER]' || $uItem === 'BODY[HEADER]') {
                        $hdr = $m['header'] . "\r\n";
                        $parts[] = "$uItem {" . strlen($hdr) . "}\r\n" . $hdr;
                    } elseif ($uItem === 'RFC822.TEXT' || $uItem === 'BODY[TEXT]' || $uItem === 'BODY.PEEK[TEXT]') {
                        $body = $m['body'];
                        if ($uItem !== 'BODY.PEEK[TEXT]') {
                            if (!in_array('\\Seen', $state['folders'][$box]['messages'][$m['uid']]['flags'], true)) {
                                $state['folders'][$box]['messages'][$m['uid']]['flags'][] = '\\Seen';
                            }
                        }
                        $parts[] = "$uItem {" . strlen($body) . "}\r\n" . $body;
                    }
                }
                if ($isUid && !$hasUid) {
                    array_unshift($parts, "UID {$m['uid']}");
                }
                write_all($sock, "* {$m['msgn']} FETCH (" . implode(' ', $parts) . ")\r\n");
            }
            write_all($sock, "$tag OK FETCH completed\r\n");
            return;

        case 'STORE':
            $box = $client['selected'];
            if ($box === null || !isset($state['folders'][$box])) {
                write_all($sock, "$tag BAD No mailbox selected\r\n");
                return;
            }
            $tokens = parse_tokens($rest);
            $seqSet = $tokens[0] ?? '';
            $action = strtoupper($tokens[1] ?? '+FLAGS.SILENT');
            $flagList = trim($tokens[2] ?? '', '() ');
            $flags = $flagList === '' ? [] : (preg_split('/\s+/', $flagList) ?: []);
            $indexed = folder_messages_indexed($state['folders'][$box]);
            $selected = parse_seq_set($seqSet, $indexed, $isUid);
            $silent = str_contains($action, '.SILENT');
            $removing = str_starts_with($action, '-');

            foreach ($selected as $m) {
                $cur = $state['folders'][$box]['messages'][$m['uid']]['flags'];
                if ($removing) {
                    $cur = array_values(array_diff($cur, $flags));
                } else {
                    foreach ($flags as $f) {
                        if (!in_array($f, $cur, true)) {
                            $cur[] = $f;
                        }
                    }
                }
                $state['folders'][$box]['messages'][$m['uid']]['flags'] = $cur;
                if (!$silent) {
                    write_all($sock, "* {$m['msgn']} FETCH (UID {$m['uid']} FLAGS (" . implode(' ', $cur) . "))\r\n");
                }
            }
            write_all($sock, "$tag OK STORE completed\r\n");
            return;

        case 'COPY':
        case 'MOVE':
            $box = $client['selected'];
            if ($box === null || !isset($state['folders'][$box])) {
                write_all($sock, "$tag BAD No mailbox selected\r\n");
                return;
            }
            $tokens = parse_tokens($rest);
            $seqSet = $tokens[0] ?? '';
            $dest = $tokens[1] ?? '';
            if (!isset($state['folders'][$dest])) {
                write_all($sock, "$tag NO [TRYCREATE] Destination mailbox does not exist\r\n");
                return;
            }
            $indexed = folder_messages_indexed($state['folders'][$box]);
            $selected = parse_seq_set($seqSet, $indexed, $isUid);
            foreach ($selected as $m) {
                $newUid = $state['folders'][$dest]['uidnext']++;
                $copy = $state['folders'][$box]['messages'][$m['uid']];
                $copy['uid'] = $newUid;
                $state['folders'][$dest]['messages'][$newUid] = $copy;
                if ($cmd === 'MOVE') {
                    unset($state['folders'][$box]['messages'][$m['uid']]);
                }
            }
            write_all($sock, "$tag OK $cmd completed\r\n");
            return;

        case 'EXPUNGE':
            $box = $client['selected'];
            if ($box !== null && isset($state['folders'][$box])) {
                $msgn = 1;
                foreach (array_keys($state['folders'][$box]['messages']) as $uid) {
                    $m = $state['folders'][$box]['messages'][$uid];
                    if (in_array('\\Deleted', $m['flags'], true)) {
                        unset($state['folders'][$box]['messages'][$uid]);
                        write_all($sock, "* $msgn EXPUNGE\r\n");
                    } else {
                        $msgn++;
                    }
                }
            }
            write_all($sock, "$tag OK EXPUNGE completed\r\n");
            return;

        case 'APPEND':
            // Check for trailing literal {N}
            if (preg_match('/^(.*)\{(\d+)\}$/', $rest, $am) === 1) {
                $prefix = trim($am[1]);
                $litLen = (int) $am[2];
                $tokens = parse_tokens($prefix);
                $box = $tokens[0] ?? '';
                $flags = [];
                $date = '15-Dec-2026 12:00:00 +0000';
                foreach (array_slice($tokens, 1) as $tok) {
                    if (str_starts_with($tok, '(') && str_ends_with($tok, ')')) {
                        $inner = trim($tok, '() ');
                        $flags = $inner === '' ? [] : (preg_split('/\s+/', $inner) ?: []);
                    } else {
                        $date = $tok;
                    }
                }
                $client['pending_append'] = [
                    'tag' => $tag,
                    'box' => $box,
                    'flags' => $flags,
                    'date' => $date,
                    'remaining' => $litLen,
                    'data' => '',
                ];
                write_all($sock, "+ Ready for literal data\r\n");
                return;
            }
            // Non-literal quoted APPEND
            $tokens = parse_tokens($rest);
            $box = $tokens[0] ?? '';
            $rawMsg = end($tokens);
            finish_append($sock, $tag, $box, [], '15-Dec-2026 12:00:00 +0000', (string) $rawMsg, $state);
            return;

        case 'IDLE':
            $box = $client['selected'] ?? 'INBOX';
            $client['in_idle'] = true;
            $client['idle_tag'] = $tag;
            write_all($sock, "+ idling\r\n");
            // Immediately deliver one deterministic new message into the selected folder and emit EXISTS!
            $newUid = $state['folders'][$box]['uidnext']++;
            $idleMsg = $state['idle_message'];
            $idleMsg['uid'] = $newUid;
            $state['folders'][$box]['messages'][$newUid] = $idleMsg;
            $count = count($state['folders'][$box]['messages']);
            write_all($sock, "* $count EXISTS\r\n");
            return;

        default:
            write_all($sock, "$tag BAD Unknown command $cmd\r\n");
            return;
    }
}

function finish_append($sock, string $tag, string $box, array $flags, string $date, string $rawMsg, array &$state): void
{
    if (!isset($state['folders'][$box])) {
        write_all($sock, "$tag NO [TRYCREATE] Mailbox does not exist\r\n");
        return;
    }
    $normalized = str_contains($rawMsg, "\r\n") ? $rawMsg : str_replace("\n", "\r\n", $rawMsg);
    $parts = explode("\r\n\r\n", $normalized, 2);
    $hdr = $parts[0] . "\r\n";
    $body = $parts[1] ?? '';
    $uid = $state['folders'][$box]['uidnext']++;
    $state['folders'][$box]['messages'][$uid] = [
        'uid' => $uid,
        'flags' => $flags,
        'header' => $hdr,
        'body' => $body,
        'internal_date' => $date,
    ];
    write_all($sock, "$tag OK [APPENDUID {$state['folders'][$box]['uidvalidity']} $uid] APPEND completed\r\n");
}

// Event loop
while (true) {
    $read = [$server];
    foreach ($clients as $c) {
        $read[] = $c['sock'];
    }
    $write = null;
    $except = null;
    $n = @stream_select($read, $write, $except, 1, 0);
    if ($n === false) {
        break;
    }
    if ($n === 0) {
        continue;
    }

    if (in_array($server, $read, true)) {
        $conn = @stream_socket_accept($server, 0);
        if ($conn !== false) {
            stream_set_blocking($conn, false);
            $id = (int) $conn;
            $clients[$id] = [
                'sock' => $conn,
                'buf' => '',
                'authenticated' => false,
                'selected' => null,
                'in_idle' => false,
                'idle_tag' => null,
                'awaiting_xoauth_ack' => null,
                'pending_append' => null,
                'close' => false,
            ];
            write_all($conn, "* OK [CAPABILITY IMAP4rev1 IDLE MOVE ID QUOTA LITERAL+] mock-imapd ready\r\n");
        }
    }

    foreach ($clients as $id => &$client) {
        if (!in_array($client['sock'], $read, true)) {
            continue;
        }
        $chunk = @fread($client['sock'], 65536);
        if ($chunk === false || ($chunk === '' && feof($client['sock']))) {
            @fclose($client['sock']);
            unset($clients[$id]);
            continue;
        }
        $client['buf'] .= $chunk;

        while (true) {
            if ($client['pending_append'] !== null) {
                $pa = &$client['pending_append'];
                $need = $pa['remaining'];
                if (strlen($client['buf']) < $need) {
                    $pa['data'] .= $client['buf'];
                    $pa['remaining'] -= strlen($client['buf']);
                    $client['buf'] = '';
                    break;
                }
                $pa['data'] .= substr($client['buf'], 0, $need);
                $client['buf'] = substr($client['buf'], $need);
                $pa['remaining'] = 0;
                // Wait for trailing CRLF after literal
                $eol = strpos($client['buf'], "\n");
                if ($eol === false) {
                    break;
                }
                $client['buf'] = substr($client['buf'], $eol + 1);
                $done = $client['pending_append'];
                $client['pending_append'] = null;
                finish_append(
                    $client['sock'],
                    $done['tag'],
                    $done['box'],
                    $done['flags'],
                    $done['date'],
                    $done['data'],
                    $state
                );
                continue;
            }

            $eol = strpos($client['buf'], "\n");
            if ($eol === false) {
                break;
            }
            $line = rtrim(substr($client['buf'], 0, $eol), "\r");
            $client['buf'] = substr($client['buf'], $eol + 1);
            handle_command($client, $line, $state);
            if ($client['close']) {
                @fclose($client['sock']);
                unset($clients[$id]);
                break;
            }
        }
    }
    unset($client);
}
