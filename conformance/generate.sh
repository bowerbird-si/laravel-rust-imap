#!/usr/bin/env sh
# Regenerates conformance/fixtures from webklex/php-imap 6.2.0 and webklex/laravel-imap 6.2.0.
# Run through `scripts/kit parity regenerate`, which uses the PHP image pinned in parity.toml.
set -eu
cd "$(dirname "$0")/php"
composer install --no-interaction --no-progress --quiet
php generate.php
