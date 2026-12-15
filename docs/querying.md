# Querying mailboxes

Build injection-safe RFC 3501 `SEARCH` queries with `WhereQuery`, control fetch order and peeking, paginate results, and process large folders in bounded chunks.

## Building queries

Create a `WhereQuery` from a `Client` (`client.query_builder()`) or a `Config` (`WhereQuery::from_config(&config)`). Every user string is quoted or literal-encoded automatically, and header names and atoms are validated before anything reaches the wire.

```rust
use laravel_rust_imap::{Config, ImapError, WhereQuery};

fn build_query() -> Result<(), ImapError> {
    let query = WhereQuery::from_config(&Config::new())
        .where_unseen()
        .where_from("example.test")
        .where_subject("Quarterly Report")
        .where_since("2026-12-01")
        .leave_unread()
        .fetch_order_desc()
        .limit(25, 1);

    let preview = query.compile_preview()?;
    assert!(preview.contains("UNSEEN"));
    assert!(preview.contains("SINCE \"01-Dec-2026\""));
    Ok(())
}
```

### Criteria reference

| Category | Methods |
| --- | --- |
| Flags | `where_all` (`all`), `where_seen` (`seen`), `where_unseen` (`unseen`), `where_answered`, `where_unanswered`, `where_deleted`, `where_undeleted`, `where_recent`, `where_old`, `where_new`, `where_flagged`, `where_unflagged` |
| Strings | `where_from` (`from`), `where_to`, `where_cc`, `where_bcc`, `where_subject`, `where_text`, `where_body`, `where_keyword`, `where_unkeyword` |
| Dates | `where_since`, `where_before`, `where_on`, `where_since_date`, `where_before_date`, `where_on_date` |
| Headers & custom | `where_header`, `where_message_id`, `where_in_reply_to`, `where_language`, `where_no_x_spam`, `where_is_x_spam`, `try_where_custom` |
| UIDs | `where_uid`, `where_uid_in` |
| Combinators | `or_where`, `and_where`, `where_not`, `not_from`, `not_seen`, `when`, `unless` |

Dates accept ISO (`2026-12-15`), RFC 3501 (`15-Dec-2026`), or `time::Date` values and are formatted using `config.date_format` (default `d-M-Y`). Invalid dates return `ImapError::InvalidDate`.

## Fetch options and peeking

By default `WhereQuery` inherits `FetchMode::Peek` (`leave_unread()`), which fetches `BODY.PEEK[HEADER]` and `BODY.PEEK[TEXT]` so the server never marks messages `\Seen`. Call `.mark_as_read()` if you intentionally want the server to set `\Seen`.

Other fetch modifiers:

- `.fetch_body(false)` fetches headers, UIDs, sizes, and flags without downloading bodies.
- `.fetch_flags(false)` skips fetching `FLAGS`.
- `.fetch_order_asc()` / `.fetch_order_desc()` controls ascending or descending ordering.
- `.sequence(SequenceType::Uid)` (default) or `.sequence(SequenceType::Msgn)` selects UID vs message sequence numbers.
- `.soft_fail(true)` collects per-message decode errors in `QueryResult::errors` instead of aborting the entire batch.

## Executing, paginating, and chunking

`Client` provides four execution modes for a `WhereQuery`:

- `client.search("INBOX", &query).await?` returns matching `Vec<u32>` IDs without fetching payloads.
- `client.count("INBOX", &query).await?` returns the match count.
- `client.fetch_messages("INBOX", &query).await?` returns a `QueryResult { messages, errors }`.
- `client.paginate("INBOX", &query, 20, 1).await?` returns `PaginatedMessages { items, total, per_page, current_page, last_page }`.
- `client.chunked("INBOX", &query, 50, 1, |batch, page| { ... true }).await?` streams batches of messages and stops early when the callback returns `false`.

For incremental sync by UID high-water mark, use `fetch_by_uid_greater`, `fetch_by_uid_greater_or_equal`, `fetch_by_uid_lower`, `fetch_by_uid_lower_or_equal`, or `filter_uids`.
