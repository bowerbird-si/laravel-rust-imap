<?php

declare(strict_types=1);

require __DIR__ . '/vendor/autoload.php';

use Composer\InstalledVersions;
use Webklex\PHPIMAP\Address;
use Webklex\PHPIMAP\Attachment;
use Webklex\PHPIMAP\Attribute;
use Webklex\PHPIMAP\Client;
use Webklex\PHPIMAP\ClientManager;
use Webklex\PHPIMAP\Config;
use Webklex\PHPIMAP\EncodingAliases;
use Webklex\PHPIMAP\IMAP;
use Webklex\PHPIMAP\Message;
use Webklex\PHPIMAP\Part;
use Webklex\PHPIMAP\Query\WhereQuery;

$root = dirname(__DIR__, 2);
$casesDir = $root . '/conformance/cases';
$fixturesDir = $root . '/conformance/fixtures';

if (!is_dir($fixturesDir)) {
    mkdir($fixturesDir, 0777, true);
}

// Clear any IMAP_* environment variables so defaults are deterministic.
foreach (array_keys($_ENV) as $key) {
    if (str_starts_with((string) $key, 'IMAP_')) {
        unset($_ENV[$key]);
        putenv($key);
    }
}
foreach (array_keys($_SERVER) as $key) {
    if (str_starts_with((string) $key, 'IMAP_')) {
        unset($_SERVER[$key]);
    }
}

$provenance = [
    'generator' => 'conformance/php/generate.php',
    'php_major_minor' => PHP_MAJOR_VERSION . '.' . PHP_MINOR_VERSION,
    'packages' => [
        'webklex/php-imap' => InstalledVersions::getPrettyVersion('webklex/php-imap'),
        'webklex/laravel-imap' => InstalledVersions::getPrettyVersion('webklex/laravel-imap'),
    ],
];

function write_fixture(string $path, array $payload): void
{
    $json = json_encode($payload, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) . "\n";
    file_put_contents($path, $json);
}

function load_cases(string $casesDir, string $name): array
{
    return json_decode(file_get_contents($casesDir . '/' . $name), true, 512, JSON_THROW_ON_ERROR);
}

function reset_mock_server(string $host, int $port): void
{
    $sock = fsockopen($host, $port, $errno, $errstr, 5);
    if ($sock === false) {
        throw new RuntimeException("Failed to connect to mock_imapd for reset: $errstr ($errno)");
    }
    fgets($sock); // greeting
    fwrite($sock, "R001 XRESET\r\n");
    fgets($sock);
    fclose($sock);
}

function make_client(string $host, int $port, array $overrides = []): Client
{
    $account = array_merge([
        'host' => $host,
        'port' => $port,
        'protocol' => 'imap',
        'encryption' => false,
        'validate_cert' => false,
        'username' => 'bob@example.test',
        'password' => 'secret-pass',
        'timeout' => 5,
    ], $overrides);

    $cm = new ClientManager([
        'accounts' => ['default' => $account],
        'decoding' => [
            'options' => [
                'header' => 'iconv',
                'message' => 'utf-8',
                'attachment' => 'utf-8',
            ],
        ],
    ]);
    return $cm->account('default');
}

function serialize_address(Address $addr): array
{
    return [
        'personal' => $addr->personal,
        'mailbox' => $addr->mailbox,
        'host' => $addr->host,
        'mail' => $addr->mail,
        'full' => $addr->full,
    ];
}

function serialize_folder($folder): array
{
    $children = [];
    foreach ($folder->children as $child) {
        $children[] = serialize_folder($child);
    }
    return [
        'path' => $folder->path,
        'full_name' => $folder->full_name,
        'name' => $folder->name,
        'delimiter' => $folder->delimiter,
        'no_inferiors' => (bool) $folder->no_inferiors,
        'no_select' => (bool) $folder->no_select,
        'marked' => (bool) $folder->marked,
        'has_children' => (bool) $folder->has_children,
        'referral' => (bool) $folder->referral,
        'children' => $children,
    ];
}

function serialize_message(Message $msg, bool $checkMasks = false): array
{
    $from = array_map('serialize_address', $msg->getFrom()->all());
    $to = array_map('serialize_address', $msg->getTo()->all());
    $cc = array_map('serialize_address', $msg->getCc()->all());
    $replyTo = array_map('serialize_address', $msg->getReplyTo()->all());

    $attachments = [];
    foreach ($msg->getAttachments() as $att) {
        $entry = [
            'id' => (string) $att->id,
            'name' => (string) $att->name,
            'filename' => (string) $att->filename,
            'content_type' => (string) $att->content_type,
            'disposition' => (string) $att->disposition,
            'size' => (int) $att->size,
            'hash' => (string) $att->hash,
            'type' => (string) $att->type,
            'content_base64' => base64_encode((string) $att->getContent()),
            'extension' => $att->getExtension(),
        ];
        if ($checkMasks) {
            $masked = $att->mask();
            $entry['mask_image_src'] = $masked->getImageSrc();
            $entry['mask_content_base64'] = $masked->getContentBase64Encoded();
        }
        $attachments[] = $entry;
    }

    $dateVal = $msg->getDate()->first();
    $dateIso = $dateVal instanceof \DateTimeInterface ? $dateVal->format('Y-m-d\TH:i:sP') : null;

    $out = [
        'subject' => (string) $msg->getSubject(),
        'message_id' => (string) $msg->getMessageId(),
        'in_reply_to' => (string) $msg->getInReplyTo(),
        'references' => array_values($msg->getReferences()->all()),
        'date_iso' => $dateIso,
        'priority' => (int) $msg->getPriority()->first(),
        'from' => $from,
        'to' => $to,
        'cc' => $cc,
        'reply_to' => $replyTo,
        'has_text_body' => $msg->hasTextBody(),
        'text_body' => $msg->getTextBody(),
        'has_html_body' => $msg->hasHTMLBody(),
        'html_body' => $msg->getHTMLBody(),
        'has_attachments' => $msg->hasAttachments(),
        'attachments' => $attachments,
    ];

    if ($checkMasks) {
        $maskedMsg = $msg->mask();
        $out['mask_html_embedded'] = $maskedMsg->getHTMLBodyWithEmbeddedBase64Images();
    }

    return $out;
}

// ===========================================================================
// 1. config-defaults.json
// ===========================================================================
$phpDefaultConfig = Config::make();
$laravelRawConfig = require __DIR__ . '/vendor/webklex/laravel-imap/src/config/imap.php';
$laravelConfig = new Config($laravelRawConfig);

$configCases = load_cases($casesDir, 'config-defaults.json');
$configResults = [];
foreach ($configCases['cases'] as $case) {
    $id = $case['id'];
    switch ($case['kind']) {
        case 'php_config_key':
            $configResults[] = [
                'id' => $id,
                'key' => $case['key'],
                'value' => $phpDefaultConfig->get($case['key']),
            ];
            break;

        case 'laravel_config_key':
            $configResults[] = [
                'id' => $id,
                'key' => $case['key'],
                'value' => $laravelConfig->get($case['key']),
            ];
            break;

        case 'config_merge':
            $merged = Config::make($case['input']);
            $acct = $case['query_account'];
            $configResults[] = [
                'id' => $id,
                'account' => $acct,
                'value' => $merged->get("accounts.$acct"),
            ];
            break;

        case 'config_merge_key':
            $merged = Config::make($case['input']);
            $values = [];
            foreach ($case['keys'] as $k) {
                $values[$k] = $merged->get($k);
            }
            $configResults[] = [
                'id' => $id,
                'values' => $values,
            ];
            break;

        case 'client_manager':
            $cm = new ClientManager(['accounts' => $case['accounts']]);
            $defClient = $cm->account();
            $bilClient = $cm->account('billing');
            $adhocClient = $cm->make($case['adhoc']);
            $configResults[] = [
                'id' => $id,
                'default' => [
                    'host' => $defClient->host,
                    'port' => $defClient->port,
                    'encryption' => $defClient->encryption,
                    'username' => $defClient->username,
                ],
                'billing' => [
                    'host' => $bilClient->host,
                    'port' => $bilClient->port,
                    'encryption' => $bilClient->encryption,
                    'username' => $bilClient->username,
                ],
                'adhoc' => [
                    'host' => $adhocClient->host,
                    'port' => $adhocClient->port,
                    'encryption' => $adhocClient->encryption,
                    'username' => $adhocClient->username,
                ],
            ];
            break;
    }
}
write_fixture($fixturesDir . '/config-defaults.json', [
    'provenance' => $provenance,
    'cases' => $configResults,
]);

// ===========================================================================
// 2. utf7-encoding.json
// ===========================================================================
$utf7Cases = load_cases($casesDir, 'utf7-encoding.json');
$utf7Results = [];
foreach ($utf7Cases['cases'] as $case) {
    $id = $case['id'];
    if ($case['kind'] === 'utf7_roundtrip') {
        $encoded = EncodingAliases::convert($case['utf8'], 'UTF-8', 'UTF7-IMAP');
        $decoded = EncodingAliases::convert($encoded, 'UTF7-IMAP', 'UTF-8');
        $utf7Results[] = [
            'id' => $id,
            'utf8' => $case['utf8'],
            'utf7_imap' => $encoded,
            'roundtrip' => $decoded,
        ];
    } elseif ($case['kind'] === 'charset_alias') {
        $utf7Results[] = [
            'id' => $id,
            'input' => $case['input'],
            'fallback' => $case['fallback'],
            'resolved' => EncodingAliases::get($case['input'], $case['fallback']),
        ];
    }
}
write_fixture($fixturesDir . '/utf7-encoding.json', [
    'provenance' => $provenance,
    'cases' => $utf7Results,
]);

// ===========================================================================
// 3. query-builder.json
// ===========================================================================
function apply_query_ops(WhereQuery $q, array $ops): void
{
    foreach ($ops as $op) {
        $method = $op[0];
        $args = array_slice($op, 1);
        if ($method === 'orWhere' || $method === 'andWhere') {
            $nested = $args[0] ?? [];
            $q->$method(function (WhereQuery $sub) use ($nested): void {
                apply_query_ops($sub, $nested);
            });
        } elseif ($method === 'when' || $method === 'unless') {
            $cond = $args[0];
            $nested = $args[1] ?? [];
            $q->$method($cond, function (WhereQuery $sub) use ($nested): void {
                apply_query_ops($sub, $nested);
            });
        } else {
            $q->$method(...$args);
        }
    }
}

$queryCases = load_cases($casesDir, 'query-builder.json');
$queryResults = [];
foreach ($queryCases['cases'] as $case) {
    $id = $case['id'];
    $cfg = Config::make($case['config'] ?? []);
    $client = new Client($cfg);
    $q = new WhereQuery($client);

    try {
        apply_query_ops($q, $case['ops']);
        $compiled = $q->generate_query();
        $queryResults[] = [
            'id' => $id,
            'ok' => true,
            'compiled' => $compiled,
            'fetch_options' => $q->getFetchOptions(),
            'fetch_body' => $q->getFetchBody(),
            'fetch_flags' => $q->getFetchFlags(),
            'fetch_order' => $q->getFetchOrder(),
            'limit' => $q->getLimit(),
            'page' => $q->getPage(),
            'sequence' => $q->getSequence(),
        ];
    } catch (Throwable $e) {
        $shortClass = (new ReflectionClass($e))->getShortName();
        $queryResults[] = [
            'id' => $id,
            'ok' => false,
            'error_class' => $shortClass,
        ];
    }
}
write_fixture($fixturesDir . '/query-builder.json', [
    'provenance' => $provenance,
    'cases' => $queryResults,
]);

// ===========================================================================
// 4. messages-mime.json
// ===========================================================================
$msgCases = load_cases($casesDir, 'messages-mime.json');
$msgResults = [];
$defaultCfg = Config::make([
    'decoding' => [
        'options' => [
            'header' => 'iconv',
            'message' => 'utf-8',
            'attachment' => 'utf-8',
        ],
    ],
]);

// Helper Attachment instance for decodeName()
$dummyMsg = Message::fromString("From: a@example.test\r\nSubject: x\r\nDate: Tue, 15 Dec 2026 00:00:00 +0000\r\n\r\nhi", $defaultCfg);
$dummyPart = new Part("Content-Type: text/plain\r\n\r\nhi", $defaultCfg);
$dummyAttachment = new Attachment($dummyMsg, $dummyPart);

foreach ($msgCases['cases'] as $case) {
    $id = $case['id'];
    switch ($case['kind']) {
        case 'message_parse':
            $msg = Message::fromString($case['raw'], $defaultCfg);
            $msgResults[] = [
                'id' => $id,
                'result' => serialize_message($msg, (bool) ($case['check_masks'] ?? false)),
            ];
            break;

        case 'filename_sanitize':
            $msgResults[] = [
                'id' => $id,
                'input' => $case['input'],
                'sanitized' => $dummyAttachment->decodeName($case['input']),
            ];
            break;

        case 'attribute_ops':
            $attr = new Attribute($case['name'], $case['initial']);
            $attr->add($case['add']);
            $msgResults[] = [
                'id' => $id,
                'name' => $attr->getName(),
                'all' => $attr->all(),
                'first' => $attr->first(),
                'last' => $attr->last(),
                'count' => $attr->count(),
                'to_string' => $attr->toString(),
                'contains_yes' => $attr->contains($case['contains_yes']),
                'contains_no' => $attr->contains($case['contains_no']),
            ];
            break;

        case 'address_format':
            $addr = new Address((object) [
                'personal' => $case['personal'],
                'mailbox' => $case['mailbox'],
                'host' => $case['host'],
            ]);
            $msgResults[] = [
                'id' => $id,
                'address' => serialize_address($addr),
                'to_string' => $addr->toString(),
            ];
            break;
    }
}
write_fixture($fixturesDir . '/messages-mime.json', [
    'provenance' => $provenance,
    'cases' => $msgResults,
]);

// ===========================================================================
// 5. imap-sessions.json (in-process scripted IMAP4rev1 server)
// ===========================================================================
$descriptors = [
    0 => ['pipe', 'r'],
    1 => ['pipe', 'w'],
    2 => ['pipe', 'w'],
];
$mockProc = proc_open([PHP_BINARY, __DIR__ . '/mock_imapd.php'], $descriptors, $pipes);
if (!is_resource($mockProc)) {
    fwrite(STDERR, "Failed to launch mock_imapd.php\n");
    exit(1);
}
$readyLine = fgets($pipes[1]);
if ($readyLine === false) {
    fwrite(STDERR, "mock_imapd.php failed: " . stream_get_contents($pipes[2]) . "\n");
    exit(1);
}
$endpoint = json_decode(trim($readyLine), true, 512, JSON_THROW_ON_ERROR);
$host = $endpoint['host'];
$port = (int) $endpoint['port'];

$sessionCases = load_cases($casesDir, 'imap-sessions.json');
$sessionResults = [];

try {
    foreach ($sessionCases['cases'] as $case) {
        $id = $case['id'];
        $scenario = $case['scenario'];
        reset_mock_server($host, $port);

        switch ($scenario) {
            case 'login_and_capabilities': {
                $client = make_client($host, $port);
                $client->connect();
                $connected = $client->isConnected();
                $caps = $client->getConnection()->getCapabilities()->validatedData();
                $noopOk = $client->getConnection()->noop()->boolean();
                $client->disconnect();
                $afterDisconnect = $client->isConnected();
                $sessionResults[] = [
                    'id' => $id,
                    'connected' => $connected,
                    'capabilities' => array_values($caps),
                    'noop_ok' => $noopOk,
                    'after_disconnect' => $afterDisconnect,
                ];
                break;
            }

            case 'login_invalid_credentials': {
                $client = make_client($host, $port, ['password' => 'wrong-pass']);
                $errClass = null;
                try {
                    $client->connect();
                } catch (Throwable $e) {
                    $errClass = (new ReflectionClass($e))->getShortName();
                }
                $sessionResults[] = [
                    'id' => $id,
                    'error_class' => $errClass,
                ];
                break;
            }

            case 'xoauth2_success': {
                $client = make_client($host, $port, [
                    'authentication' => 'oauth',
                    'password' => 'valid-oauth-token',
                ]);
                $client->connect();
                $connected = $client->isConnected();
                $client->disconnect();
                $sessionResults[] = [
                    'id' => $id,
                    'connected' => $connected,
                ];
                break;
            }

            case 'xoauth2_failure': {
                $client = make_client($host, $port, [
                    'authentication' => 'oauth',
                    'password' => 'expired-token',
                ]);
                $errClass = null;
                try {
                    $client->connect();
                } catch (Throwable $e) {
                    $errClass = (new ReflectionClass($e))->getShortName();
                }
                $sessionResults[] = [
                    'id' => $id,
                    'error_class' => $errClass,
                ];
                break;
            }

            case 'id_and_quota': {
                $client = make_client($host, $port);
                $client->connect();
                $idResp = $client->Id(['name' => 'laravel-imap-test', 'version' => '6.2.0']);
                $quota = $client->getQuota();
                $quotaRoot = $client->getQuotaRoot('INBOX');
                $client->disconnect();
                $sessionResults[] = [
                    'id' => $id,
                    'server_id' => $idResp,
                    'quota' => $quota,
                    'quota_root' => $quotaRoot,
                ];
                break;
            }

            case 'folders_hierarchical_and_flat': {
                $client = make_client($host, $port);
                $client->connect();
                $hier = [];
                foreach ($client->getFolders(true) as $f) {
                    $hier[] = serialize_folder($f);
                }
                $flat = [];
                foreach ($client->getFolders(false) as $f) {
                    $flat[] = serialize_folder($f);
                }
                $byName = $client->getFolderByName('Entwürfe');
                $byPath = $client->getFolderByPath('INBOX/Entwürfe');
                $client->disconnect();
                $sessionResults[] = [
                    'id' => $id,
                    'hierarchical' => $hier,
                    'flat' => $flat,
                    'by_name_path' => $byName?->path,
                    'by_name_full_name' => $byName?->full_name,
                    'by_path_name' => $byPath?->name,
                ];
                break;
            }

            case 'folders_with_status': {
                $client = make_client($host, $port);
                $client->connect();
                $out = [];
                foreach ($client->getFoldersWithStatus(false) as $f) {
                    $out[] = [
                        'path' => $f->path,
                        'exists' => (int) ($f->status['exists'] ?? 0),
                        'recent' => (int) ($f->status['recent'] ?? 0),
                        'uidvalidity' => (int) ($f->status['uidvalidity'] ?? 0),
                        'uidnext' => (int) ($f->status['uidnext'] ?? 0),
                    ];
                }
                $client->disconnect();
                $sessionResults[] = [
                    'id' => $id,
                    'folders' => $out,
                ];
                break;
            }

            case 'folder_crud_and_subscribe': {
                $client = make_client($host, $port);
                $client->connect();
                $utf7Created = $client->createFolder('INBOX/Projects/Café', false);
                $createdPath = $utf7Created->path;
                $createdFull = $utf7Created->full_name;
                $created = $client->createFolder('INBOX/Projects/Temp', false);
                $created->subscribe();
                $created->unsubscribe();
                $created->rename('INBOX/Projects/Archived', false);
                $renamed = $client->getFolderByPath('INBOX/Projects/Archived');
                $renamedExists = $renamed !== null;
                $client->deleteFolder('INBOX/Projects/Archived', false);
                $afterDelete = $client->getFolderByPath('INBOX/Projects/Archived', false, true);
                $client->disconnect();
                $sessionResults[] = [
                    'id' => $id,
                    'created_path' => $createdPath,
                    'created_full_name' => $createdFull,
                    'renamed_exists' => $renamedExists,
                    'deleted_absent' => $afterDelete === null,
                ];
                break;
            }

            case 'select_examine_status': {
                $client = make_client($host, $port);
                $client->connect();
                $inbox = $client->getFolder('INBOX');
                $select = $inbox->select();
                $examine = $inbox->examine();
                $status = $inbox->status();
                $client->disconnect();
                $sessionResults[] = [
                    'id' => $id,
                    'select' => [
                        'exists' => (int) $select['exists'],
                        'recent' => (int) $select['recent'],
                        'uidvalidity' => (int) $select['uidvalidity'],
                        'uidnext' => (int) $select['uidnext'],
                        'unseen' => (int) $select['unseen'],
                    ],
                    'examine' => [
                        'exists' => (int) $examine['exists'],
                        'recent' => (int) $examine['recent'],
                        'uidvalidity' => (int) $examine['uidvalidity'],
                        'uidnext' => (int) $examine['uidnext'],
                    ],
                    'status' => $status,
                ];
                break;
            }

            case 'search_and_fetch_messages': {
                $client = make_client($host, $port);
                $client->connect();
                $inbox = $client->getFolder('INBOX');
                $allMsgs = $inbox->messages()->all()->get();
                $unseenCount = $inbox->messages()->unseen()->count();
                $fromAlice = $inbox->messages()->from('alice@example.test')->get();
                $byUid = $inbox->messages()->getMessageByUid(101);
                $byMsgn = $inbox->messages()->getMessageByMsgn(2);

                $summaries = [];
                foreach ($allMsgs as $m) {
                    $summaries[] = [
                        'uid' => (int) $m->uid,
                        'msgn' => (int) $m->msgn,
                        'subject' => (string) $m->getSubject(),
                        'from' => (string) $m->getFrom(),
                        'flags' => array_values($m->getFlags()->all()),
                        'text_body' => trim($m->getTextBody()),
                        'has_html' => $m->hasHTMLBody(),
                    ];
                }
                $client->disconnect();
                $sessionResults[] = [
                    'id' => $id,
                    'all_count' => $allMsgs->count(),
                    'unseen_count_after_fetch' => $unseenCount,
                    'from_alice_uids' => $fromAlice->map(fn ($m) => (int) $m->uid)->values()->all(),
                    'by_uid_subject' => (string) $byUid->getSubject(),
                    'by_msgn_subject' => (string) $byMsgn->getSubject(),
                    'messages' => $summaries,
                ];
                break;
            }

            case 'fetch_order_and_pagination': {
                $client = make_client($host, $port);
                $client->connect();
                $inbox = $client->getFolder('INBOX');
                $descUids = $inbox->messages()->all()->setFetchBody(false)->setFetchOrderDesc()->get()
                    ->map(fn ($m) => (int) $m->uid)->values()->all();
                $page1 = $inbox->messages()->all()->setFetchBody(false)->limit(1, 1)->get()
                    ->map(fn ($m) => (int) $m->uid)->values()->all();
                $page2 = $inbox->messages()->all()->setFetchBody(false)->limit(1, 2)->get()
                    ->map(fn ($m) => (int) $m->uid)->values()->all();
                $greater = $inbox->messages()->getByUidGreater(101)
                    ->map(fn ($m) => (int) $m->uid)->values()->all();
                $client->disconnect();
                $sessionResults[] = [
                    'id' => $id,
                    'desc_uids' => $descUids,
                    'page1_uids' => $page1,
                    'page2_uids' => $page2,
                    'uid_greater_101' => $greater,
                ];
                break;
            }

            case 'overview': {
                $client = make_client($host, $port);
                $client->connect();
                $inbox = $client->getFolder('INBOX');
                $ov = $inbox->overview('1:*');
                $mapped = [];
                foreach ($ov as $uid => $attrs) {
                    $mapped[(string) $uid] = [
                        'subject' => isset($attrs['subject']) ? (string) $attrs['subject'] : '',
                        'message_id' => isset($attrs['message_id']) ? (string) $attrs['message_id'] : '',
                    ];
                }
                $client->disconnect();
                $sessionResults[] = [
                    'id' => $id,
                    'overview' => $mapped,
                ];
                break;
            }

            case 'flags_set_unset': {
                $client = make_client($host, $port);
                $client->connect();
                $inbox = $client->getFolder('INBOX');
                $msg = $inbox->messages()->getMessageByUid(101);
                $msg->setFlag('Flagged');
                $hasFlaggedAfterSet = $msg->hasFlag('Flagged');
                $flagsAfterSet = array_values($msg->getFlags()->all());
                $msg->unsetFlag('Flagged');
                $hasFlaggedAfterUnset = $msg->hasFlag('Flagged');
                $flagsAfterUnset = array_values($msg->getFlags()->all());
                $client->disconnect();
                $sessionResults[] = [
                    'id' => $id,
                    'has_flagged_after_set' => $hasFlaggedAfterSet,
                    'flags_after_set' => $flagsAfterSet,
                    'has_flagged_after_unset' => $hasFlaggedAfterUnset,
                    'flags_after_unset' => $flagsAfterUnset,
                ];
                break;
            }

            case 'append_copy_move': {
                $client = make_client($host, $port);
                $client->connect();
                $inbox = $client->getFolder('INBOX');
                $rawNew = "From: Append Sender <append@example.test>\r\nTo: Bob Example <bob@example.test>\r\nSubject: Appended Message\r\nDate: Tue, 15 Dec 2026 13:00:00 +0000\r\nMessage-ID: <appended-1@example.test>\r\n\r\nAppended body line.\r\n";
                $inbox->appendMessage($rawNew, ['\\Seen'], '15-Dec-2026 13:00:00 +0000');
                $statusAfterAppend = $inbox->status();
                $appended = $inbox->messages()->getMessageByUid(103);
                $copied = $appended->copy('INBOX/Archive');
                $moved = $appended->move('INBOX/Trash');
                $inboxAfterMove = $inbox->status();
                $archiveAfterCopy = $client->getFolder('INBOX/Archive')->status();
                $trashAfterMove = $client->getFolder('INBOX/Trash')->status();
                $client->disconnect();
                $sessionResults[] = [
                    'id' => $id,
                    'inbox_messages_after_append' => $statusAfterAppend['messages'],
                    'copied_uid' => $copied ? (int) $copied->uid : null,
                    'moved_uid' => $moved ? (int) $moved->uid : null,
                    'inbox_messages_after_move' => $inboxAfterMove['messages'],
                    'archive_messages_after_copy' => $archiveAfterCopy['messages'],
                    'trash_messages_after_move' => $trashAfterMove['messages'],
                ];
                break;
            }

            case 'delete_restore_expunge': {
                $client = make_client($host, $port);
                $client->connect();
                $inbox = $client->getFolder('INBOX');
                $msg = $inbox->messages()->getMessageByUid(102);
                $msg->delete(false);
                $hasDeletedBeforeRestore = $msg->hasFlag('Deleted');
                $msg->restore(false);
                $hasDeletedAfterRestore = $msg->hasFlag('Deleted');
                $msg->delete(true);
                $statusAfterExpunge = $inbox->status();
                $client->disconnect();
                $sessionResults[] = [
                    'id' => $id,
                    'has_deleted_before_restore' => $hasDeletedBeforeRestore,
                    'has_deleted_after_restore' => $hasDeletedAfterRestore,
                    'inbox_messages_after_expunge' => $statusAfterExpunge['messages'],
                ];
                break;
            }

            case 'idle_new_message': {
                $client = make_client($host, $port);
                $client->connect();
                $inbox = $client->getFolder('INBOX');
                $inbox->select();
                // Drive ImapProtocol::idle() + nextLine() + done() directly so the PHP oracle
                // exercises the RFC 2177 IDLE wire flow without Folder::idle()'s getConnection()->noop() loop.
                $conn = $client->connection;
                $conn->idle();
                $existsLine = trim($conn->nextLine(\Webklex\PHPIMAP\Connection\Protocols\Response::empty()));
                $doneOk = $conn->done();
                $msgn = null;
                if (preg_match('/^\*\s+(\d+)\s+EXISTS$/i', $existsLine, $em) === 1) {
                    $msgn = (int) $em[1];
                }
                $received = null;
                if ($msgn !== null) {
                    $m = $inbox->messages()->getMessageByMsgn($msgn);
                    $received = [
                        'msgn' => $msgn,
                        'subject' => (string) $m->getSubject(),
                        'from' => (string) $m->getFrom(),
                        'text_body' => trim($m->getTextBody()),
                    ];
                }
                $client->disconnect();
                $sessionResults[] = [
                    'id' => $id,
                    'exists_line' => $existsLine,
                    'done_ok' => $doneOk,
                    'received' => $received,
                ];
                break;
            }

            case 'message_thread': {
                $client = make_client($host, $port);
                $client->connect();
                $inbox = $client->getFolder('INBOX');
                $sent = $client->getFolder('INBOX/Sent');
                $rootMsg = $inbox->messages()->getMessageByUid(101);
                $thread = $rootMsg->thread($sent);
                $threadIds = [];
                foreach ($thread as $tm) {
                    $threadIds[] = (string) $tm->getMessageId();
                }
                sort($threadIds);
                $client->disconnect();
                $sessionResults[] = [
                    'id' => $id,
                    'thread_count' => $thread->count(),
                    'message_ids' => $threadIds,
                ];
                break;
            }
        }
    }
} finally {
    proc_terminate($mockProc);
    foreach ($pipes as $p) {
        @fclose($p);
    }
    proc_close($mockProc);
}

write_fixture($fixturesDir . '/imap-sessions.json', [
    'provenance' => $provenance,
    'cases' => $sessionResults,
]);

fwrite(STDOUT, "Generated fixtures cleanly in $fixturesDir\n");
