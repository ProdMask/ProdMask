# prodmask

[![CI](https://github.com/ProdMask/ProdMask/actions/workflows/ci.yml/badge.svg)](https://github.com/ProdMask/ProdMask/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/ProdMask/ProdMask.svg)](https://pkg.go.dev/github.com/ProdMask/ProdMask)
[![Release](https://img.shields.io/github/v/release/ProdMask/ProdMask)](https://github.com/ProdMask/ProdMask/releases)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

**Read-only MySQL and MariaDB scanner, staging leak checker, and an MCP server that masks personal data for coding agents.**

Find personal data, live API/payment keys, and active emails, webhooks, or scheduled renewals before a staging copy touches real customers, or let coding agents query a database from your development environment, with the personal data and secrets it recognises replaced by tokens, and no writes.

Single Go binary · 1 direct dependency (`go-sql-driver/mysql`) · Apache-2.0 · Zero telemetry · Reports never hold sampled values.

![A terminal demo in two tabs: prodmask scan on the fake shop, with its findings by table and what staging could do to real people, and prodmask mcp, which answers a query with tokens in place of personal data and refuses an UPDATE](https://raw.githubusercontent.com/ProdMask/ProdMask/main/docs/demo.gif)

## What is included

| Command | What it does |
| --- | --- |
| `prodmask scan` | Audits a live MySQL/MariaDB database for PII, secrets, and live side effects (payments, mailers, webhooks, cron/queues). |
| `prodmask scan --dump` | Audits a SQL dump file, plain or gzip, for PII and secrets. It needs no database server, and it doesn't check live side effects. |
| `prodmask mcp` | Runs a local stdio MCP server so AI coding agents can inspect a database read-only with PII and secrets tokenized on the fly. |
| `prodmask leak-check` | Checks whether an existing staging database or masked dump still holds sampled real customer values from production, using keyed hashes. |
| `prodmask evidence verify` | Verifies cryptographically signed evidence reports produced by ProdMask Pro. |

Built-in presets for **WordPress** (including multisite), **WooCommerce** (including HPOS and Action Scheduler), **Magento 2**, and **Laravel**, and works on any custom MySQL or MariaDB schema. Tested in CI on MySQL 8.4 and MariaDB 11.8.

See a [sample report](https://prodmask.com/sample-report) from test databases filled with made-up customers.

## What `prodmask scan` reports

* **Personal data and secrets:**
  * Emails, phone numbers, addresses, names, dates of birth, national and tax IDs, device and hardware IDs, push notification tokens, and private messages or notifications.
  * IBANs, card numbers, password hashes, and plaintext passwords.
  * ~60+ API key and token formats (Stripe, AWS, GitHub, Slack, Discord, Telegram, Google OAuth, Paddle, Postman, and more), keys labelled `apikey`, and credentials inside URLs and `Authorization` headers ([what counts](docs/credentials.md)), including inside JSON and PHP-serialized values.
* **What staging would do to real people:**
  * Payment gateways enabled in live mode (such as Stripe, PayPal or Braintree).
  * Mail settings configured to reach real customer or staff inboxes.
  * Active webhooks and scheduled remote backups (such as UpdraftPlus to S3).
  * Scheduled subscription renewals, pending cron jobs, and queued workers.
* **Table relationships:** Declared foreign keys plus links inferred from naming and verified against the data, including Laravel polymorphic relations.

A column is found by its name or by its values. The names the scan knows are English, with a few words of other languages for some kinds of data, such as some countries' own names for their national IDs. Under a name it doesn't know, a column is found only where the values show what it holds: email addresses, phone numbers written with a leading `+`, with brackets or in at least three groups (`210 555 0101`), IBANs, card numbers, keys, tokens and password hashes of a known format, IP addresses and a few other kinds with a form of their own. People's names, street addresses, dates of birth and plain numbers, such as a phone number or an ID written as digits only, aren't found there.

Reports list table, column, key, and JSON path names with counts and categories, never sampled values. Key names that embed personal data or act as user-keyed maps are collapsed into patterns (such as `um_email_as_username_*`) or replaced with `(key hidden)` ([which keys are hidden](docs/config.md#keys-the-scan-doesnt-show)).

Preset rules cover Magento 2.4 Open Source and Adobe Commerce with or without table prefixes; live DB CI tests run against a trimmed, unprefixed 2.4 schema. Of several shops in one database, the one with the shortest table prefix is checked, and the report names the others. `--fail-on` then fails, unless `--fail-except "other Magento shops"` accepts it, for when those others are only old copies. One that's in use can be checked by itself first, in a database that holds its tables alone.

## Try it on the fake shop

### Option 1: Docker only (no local install)

Clone the sample WooCommerce shop (filled with invented customers, orders, and keys) and scan it with the official image:

```bash
git clone --depth 1 https://github.com/ProdMask/ProdMask.git
cd ProdMask/examples
docker compose run --rm scan
```

Remove the container and volumes when finished:

```bash
docker compose --profile scan down -v
```

### Option 2: Scan a SQL dump offline (no database connection)

Already have a `mysqldump` or `mariadb-dump` file? Scan it locally without touching a live server:

```bash
prodmask scan --dump backup.sql
```

<details>
<summary>Run the fake shop locally with a pre-installed prodmask binary (or PowerShell)</summary>

```bash
git clone --depth 1 https://github.com/ProdMask/ProdMask.git
cd ProdMask/examples
docker compose up -d --wait
PRODMASK_PASSWORD=demo prodmask scan --dsn 'mysql://prodmask_ro@127.0.0.1:3399/shop'
docker compose down -v
```

See [examples/README.md](examples/README.md) for PowerShell steps and instructions for loading the shop into your own server.

</details>

## Install

### Docker

Multi-arch images (`linux/amd64`, `linux/arm64`) are published to GHCR. Pin a version:

```bash
docker run --rm ghcr.io/prodmask/prodmask:0.20.0 version
```

### Go

Requires Go 1.27 or later. The sole direct dependency is `github.com/go-sql-driver/mysql`:

```bash
go install github.com/ProdMask/ProdMask/cmd/prodmask@latest
```

### Install script (Linux and macOS)

Download the script, read it, then run it:

```bash
curl -fsSLO https://raw.githubusercontent.com/ProdMask/ProdMask/main/install.sh
less install.sh
sh install.sh
```

It puts the newest release into `~/.local/bin`, without `sudo`, and only if the archive matches the release's `checksums.txt`. `--version` picks another release, and `--dir` another folder.

### Prebuilt binaries (Linux, macOS, Windows; amd64 & arm64)

1. Download the archive for your platform and `checksums.txt` from the [releases page](https://github.com/ProdMask/ProdMask/releases).
2. Verify the archive against `checksums.txt` (replace `linux_amd64` with your archive; on macOS use `shasum -a 256 -c`; on Windows compare with `Get-FileHash`):

   ```bash
   grep _linux_amd64.tar.gz checksums.txt | sha256sum -c
   ```

   Releases after v0.19.0 also carry a signed record of the repository, commit and workflow that built each archive. To check it with the [GitHub CLI](https://cli.github.com): `gh attestation verify <archive> --repo ProdMask/ProdMask`.

3. Unpack the archive and place `prodmask` on your `PATH`.

## Scan a live database

Pass credentials through `PRODMASK_PASSWORD` so the password stays out of shell history and process listings:

```bash
PRODMASK_PASSWORD='…' prodmask scan --dsn 'mysql://prodmask_ro@db.internal:3306/shop'
```

`--dsn` accepts a URL (`mysql://user@host:port/db?tls=true` or `?socket=/path/mysqld.sock`), the Go driver form (`user@tcp(host:3306)/db`), or the `PRODMASK_DSN` environment variable. Session variables in a DSN are ignored and connections always use `utf8mb4`.

On a WordPress, Laravel, or Magento 2 install, `--project` reads plain connection values straight from `wp-config.php`, `.env` (beside `artisan`), or `app/etc/env.php` without executing PHP:

```bash
prodmask scan --project /var/www/shop
```

<details>
<summary>Details: --project config rules and Docker host networking</summary>

**`--project` rules:**
* Reads plain values only from the config file in the given directory. Refuses dynamic lookups (`getenv()`, Bedrock `env()`, `${VAR}`, or included config files); use `--dsn` for those.
* For Laravel URL keys (`DATABASE_URL` pre-Laravel 11, `DB_URL` Laravel 11+), `--project` uses a URL key only when both keys or separate `DB_*` keys agree; otherwise it asks for `--dsn`.
* `--project` does not mix with `--dsn` and ignores `PRODMASK_DSN` and `PRODMASK_PASSWORD`.
* Prints only the config file name and connection target, never the folder path, password, or socket path.
* Connects to `localhost` over TCP since PHP's default socket path is unknown to the scanner.

**Scanning a local database from Docker:**
* **Linux:** add `--network host` and use `127.0.0.1` in the DSN (or `--add-host host.docker.internal:host-gateway` for non-loopback listeners).
* **macOS / Windows (Docker Desktop):** use `host.docker.internal` as the host, or enable host networking in Docker Desktop settings.
* **Same Docker Compose project:** use the database service name as the host.

```bash
PRODMASK_PASSWORD='…' docker run --rm --network host -e PRODMASK_PASSWORD \
  ghcr.io/prodmask/prodmask:0.20.0 scan --dsn 'mysql://prodmask_ro@127.0.0.1:3306/shop'
```

To write a report file from Docker on Linux:

```bash
docker run --rm --network host -e PRODMASK_PASSWORD --user "$(id -u):$(id -g)" -v "$PWD:/work" \
  ghcr.io/prodmask/prodmask:0.20.0 scan --dsn 'mysql://prodmask_ro@127.0.0.1:3306/shop' \
  --format markdown --out report.md
```

</details>

## Give a coding agent the database (`prodmask mcp`)

`prodmask mcp` runs a local stdio Model Context Protocol server for coding agents and MCP-compatible environments. It exposes four read-only tools (`about`, `list_tables`, `describe_table`, `query`) protected by four safety layers:

1. Every statement is verified to be a single read before it reaches the server.
2. Logins with write or administrative privileges are refused (`prodmask mcp --check` tests a login and exits `0` if safe or `3` if refused).
3. Queries run inside a read-only session with server-side time limits and row ceilings.
4. The personal data and secrets it recognises are replaced with tokens (for example, `[email 3f9a1c2b7d4e]`) before rows reach the model, and text read indirectly from a key/value table is withheld. [It doesn't catch everything](docs/coding-agents.md#what-it-doesnt-catch).

Verify your read-only login, then add the stdio server to your coding agent or editor's user-level MCP configuration:

```bash
PRODMASK_PASSWORD='…' prodmask mcp --check --dsn 'mysql://agent@db.internal:3306/shop'
```

```json
{
  "mcpServers": {
    "prodmask": {
      "command": "prodmask",
      "args": ["mcp"],
      "env": {
        "PRODMASK_DSN": "mysql://agent@db.internal:3306/shop",
        "PRODMASK_PASSWORD": "…"
      }
    }
  }
}
```

Or run over Docker:

```bash
docker run --rm -i -e PRODMASK_DSN -e PRODMASK_PASSWORD ghcr.io/prodmask/prodmask:0.20.0 mcp
```

If you are pointing an agent at a database already masked by ProdMask Pro, pass `--copy` instead so the agent reads the masked values directly. See [docs/coding-agents.md](docs/coding-agents.md) for client setup examples, limits, and exact login requirements.

## Check a dump file (`--dump`)

`scan`, `leak-check hash`, and `leak-check compare` all accept `--dump FILE` to inspect SQL dump files with no database server required, directly after `mysqldump`, `mariadb-dump`, `gdpr-dump`, or `myanon`:

```bash
prodmask scan --dump staging.sql
```

**Gating a masked dump in CI:** `prodmask scan` checks data *shapes*, and a realistic fake email still looks like an email. To gate a masked dump in CI, run `leak-check compare --dump` instead so the check verifies that no sampled *real* production values survived masking.

See [docs/dump-check.md](docs/dump-check.md) for pipeline examples with `mysqldump`, `gdpr-dump`, and `myanon`, exit statuses, and what dump checks cannot prove.

## Check a staging database for real values (`prodmask leak-check`)

`prodmask leak-check` checks whether a staging database (or dump) still contains a sample of real customer values from production. Your key never leaves your infrastructure, and the report prints counts per column, never values.

```bash
# 1. Generate a key (keep leak.key and the hash file out of git; treat the hash file as personal data)
prodmask leak-check key --out leak.key

# 2. Sample flagged columns on production and write keyed hashes
PRODMASK_PASSWORD='…' prodmask leak-check hash \
  --dsn 'mysql://prodmask_ro@prod.internal:3306/shop' \
  --key-file leak.key \
  --out shop.leakhashes.json

# 3. Scan those columns in full on staging (or pass --dump staging.sql)
PRODMASK_PASSWORD='…' prodmask leak-check compare \
  --dsn 'mysql://prodmask_ro@staging.internal:3306/shop' \
  --key-file leak.key \
  --hashes shop.leakhashes.json \
  --fail-on high
```

A zero count is not proof that no real values remain: only a sample is hashed, and only high-entropy categories unlikely to match by chance are checked (emails, phone numbers, IBANs, national/tax IDs, payment tokens, password hashes, and secrets, not names or street addresses). See [docs/leak-check.md](docs/leak-check.md) for odds, costs, exit codes, and data protection notes.

## CI integration

### GitHub Actions

Pin the action to a release tag. It downloads that release, verifies it against `checksums.txt`, passes credentials strictly via environment variables, and fails on findings at or above `fail-on` (default: `high`):

```yaml
- uses: ProdMask/ProdMask@v0.20.0
  id: prodmask
  with:
    dsn: ${{ secrets.STAGING_DSN }}
    password: ${{ secrets.STAGING_DB_PASSWORD }}
    fail-on: high
```

The step also fails, with status 1, when the scan couldn't look; its log says why. For a login that may read only some tables on purpose, set `fail-except` to `the rest of the database`. It takes one value a line, and `other Magento shops` too.

In a **private** repository, the Markdown report is written to the job summary automatically and can be uploaded as an artifact:

```yaml
- uses: actions/upload-artifact@v7
  if: always()
  with:
    name: prodmask-report
    path: ${{ steps.prodmask.outputs.report }}
```

In a **public** repository, job summaries are suppressed by default (and you should omit artifact uploads) because reports name your tables and columns.

**Inputs:** `dsn` (required), `password`, `fail-on`, `fail-except`, `preset`, `timeout`, `report`, `summary` (`auto`, `true`, `false`), `version`.
**Outputs:** `report`, `exit-code`, `summary-written`.

<details>
<summary>Other CI systems (GitLab CI, generic Docker runners)</summary>

Set `PRODMASK_DSN` and `PRODMASK_PASSWORD` as masked CI/CD variables:

```yaml
prodmask:
  image:
    name: ghcr.io/prodmask/prodmask:0.20.0
    entrypoint: [""]
  script:
    - prodmask scan --fail-on high
```

</details>

## How it stays safe on production

* **Read-only by construction:** Beyond fixed driver startup statements, every query is checked to be a read before it is sent. Use a read-only database user anyway so the server enforces it too.
* **Session and query limits:** Uses a single read-only session (`transaction_read_only`) in autocommit mode, a 5-second `lock_wait_timeout`, `sql_big_selects` enabled, the server's own `sql_select_limit` lifted in that session, a server-side statement timeout (`max_statement_time` on MariaDB, `max_execution_time` on MySQL, default `10s`), and server-side text truncation at 4,096 characters (65,536 for settings). When that timeout stops the list of tables and columns, as on a server that has only just started, prodmask reads it again, up to 6 times in all.
* **Bounded sampling:** Reads up to 300 rows per table (and for key/value tables such as `wp_postmeta`, reads whole only if small, otherwise up to 20 rows per key or a 3,000-row sample).
* **No value leakage:** Reports contain table/column/key names, counts, and categories, never sampled values.
* **Process hardening:** On Linux, every command keeps its memory and environment (such as `PRODMASK_PASSWORD` and sampled rows) out of core dumps and away from the user's other processes. A password inside `--dsn` still shows in the process list.
* **Zero outbound traffic:** Connects only to the database you specify. No telemetry, no update checks, no vendor account.

<details>
<summary>Details: query behavior and read-only database user</summary>

* Every sampling query is a `SELECT` with a `LIMIT`, ordered by primary key where present (key/value lookups use a `LIMIT` per key).
* Binary columns are skipped, except binary columns of up to 16 bytes named like IP addresses (read as hex in the same sampling query, decoded in memory, and never printed).
* Row counts come from `information_schema` estimates.
* Key/value tables up to 20,000 rows and 32 MB are read once; larger indexed tables list keys (up to 256 MB for prefix-indexed tables) and sample up to 20 rows per key, capped at 3,000 keys and 32 MB per table (30,000 keys, 256 MB of values, and 1 GB of full-scan listings/passes overall).

Create a dedicated read-only user:

```sql
CREATE USER 'prodmask_ro'@'%' IDENTIFIED BY '…';
GRANT SELECT, SHOW VIEW ON shop.* TO 'prodmask_ro'@'%';
```

The report warns when the login can modify the database, and when it isn't allowed to read all of it. In that second case `--fail-on` fails too, since the server doesn't say which tables are left out. For a login limited on purpose, add `--fail-except "the rest of the database"`. To find out, a scan asks once for a table that isn't there, `prodmask_no_such_table`. A `DENY` on a single table, which MariaDB 13.1 brings, goes unnoticed.

</details>

## Verify signed evidence reports

Check evidence reports signed by ProdMask Pro offline:

```bash
prodmask evidence verify --key customer.pub prodmask-evidence-20261201-100000-abcdefghij23.json
```

See [docs/evidence.md](docs/evidence.md) for verification flags and public key handling.

## prodmask Pro

Everything in this repository (`scan`, `--dump`, `leak-check`, `mcp`, `evidence verify`, and the GitHub Action) is free and open source under the Apache-2.0 license.

If you also want automated masked staging copies with consistent fake customers across tables, live side-effect neutralizers, fail-closed schema-drift CI gates, and signed evidence reports, see [prodmask.com](https://prodmask.com/).

### Pro release verification key

Pro release checksum files are signed with minisign (key ID `1B96620872FA537D`):

```text
RWR9U/pyCGKWG6WkijsA6H8HDQghEFq7ix9bA4IdyMS9BsGbA9ctqOuP
```

Verify `checksums.txt` against this key, then verify your archive against `checksums.txt` as in [Install](#install):

```bash
minisign -Vm checksums.txt -P RWR9U/pyCGKWG6WkijsA6H8HDQghEFq7ix9bA4IdyMS9BsGbA9ctqOuP
```

See the [install and verify guide](https://prodmask.com/docs/install) for verification commands.

## Security & changelog

* **Security issues:** Report vulnerabilities privately following [SECURITY.md](SECURITY.md) (do not open a public issue or include real database values).
* **Changes & upgrade notes:** New versions can detect more findings or adjust severities; see [CHANGELOG.md](CHANGELOG.md) before upgrading pinned CI jobs.
* **License:** [Apache-2.0](LICENSE) (see also [NOTICE](NOTICE)).
