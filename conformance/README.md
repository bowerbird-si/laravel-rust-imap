# Conformance fixtures

This folder holds the PHP parity oracle for `webklex/php-imap` 6.2.0 and `webklex/laravel-imap` 6.2.0.
Both `laravel-rust-imap` and `laravel-go-imap` test against these fixtures.

## Structure

- `php/`: Pinned Composer project (`webklex/php-imap` 6.2.0, `webklex/laravel-imap` 6.2.0), the
  deterministic in-process scripted IMAP4rev1 server (`mock_imapd.php`), and `generate.php`.
- `cases/`: Input definitions across five groups (`config-defaults.json`, `utf7-encoding.json`,
  `query-builder.json`, `messages-mime.json`, `imap-sessions.json`). All data is synthetic
  (`example.test` addresses); no real mail account is contacted.
- `fixtures/`: Generated expected outputs produced by PHP itself, with provenance metadata.

## Regenerating

```sh
scripts/kit parity regenerate
scripts/kit parity check
```
