# The staging leak check

`prodmask leak-check` answers one question: how many real production values are on this staging database?

It's for a staging database made by your own masking script, or one you inherited. It samples the columns `prodmask scan` flags on production and keeps keyed hashes of those values, under a key only you hold. Then it reads those columns whole on staging, hashes what it finds the same way, and reports per column how many of the sampled values turned up. Reports hold counts, never a value or a row.

## What it can't tell you

Read this first, because a zero is the result most people hope for.

- **A zero is not proof.** Only a sample of values is looked for. See [the odds](#the-odds).
- **Only some kinds of data count:** email addresses, phone numbers, IBANs, national and tax IDs, payment tokens, password hashes and secrets. Real names, street addresses, cities and dates aren't looked for, because they match by chance, so they can still be there.
- **Card numbers aren't hashed.** `prodmask scan` on staging samples for them, and any real-looking card number there is a problem wherever it came from.
- **Only columns flagged on production are read.** A column `scan` didn't flag isn't looked at.
- **A value that was changed doesn't match.** A real name before a swapped domain, a common home-made mask, reads as a zero, and so does a real address with a suffix added.
- **Values no longer on production can't be sampled.** Copies of deleted customers on staging aren't found.

## Use

```bash
prodmask leak-check key --out leak.key
```

```bash
PRODMASK_PASSWORD='…' prodmask leak-check hash --dsn 'mysql://prodmask_ro@prod.internal:3306/shop' --key-file leak.key --allow-email shop.example --out shop.leakhashes.json
```

```bash
PRODMASK_PASSWORD='…' prodmask leak-check compare --dsn 'mysql://prodmask_ro@staging.internal:3306/shop' --key-file leak.key --hashes shop.leakhashes.json --fail-on high
```

`--dsn` is required on both steps unless a step reads a dump file instead (see [a dump file](#a-dump-file)), and `PRODMASK_DSN` is ignored: a wrong source gives a comforting zero, and a wrong target reads whole columns on production. **`compare` belongs on staging. Never point it at production.**

Run both steps from one machine if it can reach both databases, so the file never moves. Otherwise move it yourself, with something like `scp`. The tool never moves it.

### `hash`

| Flag | Default | |
|---|---|---|
| `--dsn` | | production's connection string. Give this or `--dump`, not both |
| `--dump` | | a dump file of production to read in place of a server: a path, never `-`. See [hash from a dump](#hash-from-a-dump) |
| `--database` | | with `--dump`: the database of the dump to read, when the file holds several |
| `--out` | required | the file to write. There's no way to send it to standard output, so it can't land in a CI log |
| `--key-file` | `$PRODMASK_LEAK_KEY` | the file holding the key |
| `--allow-email` | | keep staff addresses out: a domain with its subdomains, or an exact address. Can be given many times. Put an address with an apostrophe in double quotes, as in `"sean.o'brien@shop.example"`. An allowed address also keeps out a longer one that ends in it after its last apostrophe: `brien@shop.example` keeps that one out too |
| `--preset` | `auto` | as in `scan` |
| `--timeout` | `10s` | server-side limit for each statement. When it stops the list of tables and columns, as on a server that has only just started, prodmask reads it again, up to 6 times in all. Not allowed with `--dump` |
| `--force` | | overwrite `--out` |

### `compare`

| Flag | Default | |
|---|---|---|
| `--dsn` | | staging's connection string. Give this or `--dump`, not both |
| `--dump` | | a dump file of staging to read in place of a server, or `-` for standard input. See [a dump file](#a-dump-file) |
| `--database` | | with `--dump`: the database of the dump to read |
| `--hashes` | required | the file `hash` wrote |
| `--key-file` | `$PRODMASK_LEAK_KEY` | the file holding the key |
| `--allow-email` | | skip staff addresses, as on `hash`. You can add one here without running `hash` again |
| `--fail-on` | `none` | see [the gate](#the-gate) |
| `--fail-except` | | a column, key or table that can't fail the gate, `the rest of the dump`, which accepts a dump that [looks cut short](dump-check.md#a-dump-that-looks-cut-short), or `the rest of the database`, which accepts a hash file made by a login that may read only some tables. Can be given many times |
| `--format` | `text` | `text` or `json` |
| `--out` | stdout | write the report to a file |
| `--max-time` | `1h` | the limit on the whole read, 0 for none |
| `--timeout` | `60s` | server-side limit for each statement. When it stops the list of tables and columns, as on a server that has only just started, prodmask reads it again, up to 6 times in all. Not allowed with `--dump` |
| `--force` | | overwrite `--out` |
| `--no-color` | | plain text report without colours (also: `$NO_COLOR`) |

A line on standard error always says what was found, so a CI log has it even with `--out`. With no match, that line says a zero isn't proof, or that nothing was read. Another can follow it: why `--fail-on` failed, or that it accepted a dump that looks cut short.

## A dump file

`compare` can read a dump file of staging in place of a server, for a copy that was made as a file, or by a masking tool that works from a dump to a dump:

```bash
prodmask leak-check compare --dump staging-masked.sql.gz --key-file leak.key --hashes shop.leakhashes.json --fail-on high
```

```bash
gunzip -c staging-masked.sql.gz | prodmask leak-check compare --dump - --database shop --key-file leak.key --hashes shop.leakhashes.json
```

It needs no server. The file is read once, plain or gzip, by the same reader as [`scan --dump`](dump-check.md), and every value of the columns and keys in the hash file is counted as it passes, through the same extractor and hashes as on a database. Text is cut at the same number of characters as the hash file's column, as a server cuts it. A dump and the database loaded from it give the same counts, unless the dump drops or empties a table after its rows.

- **`--database`** limits the read to one database of the dump. Without it, the first database that holds a table of the hash file is read. If a second database holds a table of the hash file too, the check stops with status 2 and no report, and says to pass `--database`: from standard input there's no way to list the databases first. A dump that never names its database, as `mysqldump` writes one database without `--databases`, holds its tables in an unnamed one, which `--database` then names, as for `scan --dump`; if a named database in the file holds a table of the hash file too, the check stops with status 2. Reports show that database as "an unnamed database".
- **`--timeout` isn't allowed,** since no statement is sent. `--max-time` limits the read, and a column it stops is reported as stopped.
- **A path is shown nowhere.** The report names the file by its base name, or "standard input". Errors opening it say why in fixed words, and never repeat the path.
- **The report says "dump file" in place of the server,** "not in the dump" in place of "not on staging", and ends with a line that says every value was read and that production's hashes are a sample, so a zero isn't proof. The JSON report carries the same line under `dump`, with the file's counts and the statements it couldn't read.

**What the gate does with a dump.** Every state but "read" fails `--fail-on`, as on a database. A column of a dump is:
- read in whole;
- not in the dump: the table or column isn't there;
- unreadable: a view, a binary column, or a table the dump gives rows for but never creates and whose INSERTs name no columns;
- stopped by `--max-time`;
- stopped because a statement of its table wasn't read: an `INSERT ... SELECT`, for example, or a form the reader doesn't follow. The columns of the other tables are still read;
- stopped because the dump [looks cut short](dump-check.md#a-dump-that-looks-cut-short) and this is the table it stopped in, or, in a dump made with `--skip-add-locks`, the last one, which may be whole. Tables before it are read in whole, and tables after it are not in the dump or have no row in it;
- stopped because the dump looks cut short, and creates the table but holds no row of it: its rows may come later, as in a file that holds every table's structure first (`mysqldump --no-data`, then `mysqldump --no-create-info`). A table emptied on purpose is stopped too in such a dump;
- stopped because a statement wasn't read and its table can't be told, which stops every column.

A dump that looks cut short fails `--fail-on` as well, even when every column the hash file names was read: a dump that stopped part-way isn't the one that was meant. For a dump cut on purpose, `--fail-except "the rest of the dump"` accepts the cut, with a line on standard error. A column that's stopped or not in the dump still needs its own `--fail-except`, with the name the report lists: its table's name would also cover any column that was read. Naming a column keeps a real value found in it from failing the gate too, so read its line in the report, and don't name every column: then no value could fail the gate. If the file ends inside a statement whose table can't be told, which stops every column, remove that statement instead.

The same words accept [a hash file made from a cut dump](#hash-from-a-dump). So a command that gives them for its hash file accepts a cut in the dump it reads as well: a masked dump that stopped part-way can then pass, with that line.

A match still exits 3 first. An unread statement of a table the hash file doesn't name, or of another database than the one read, costs nothing, unless the file ends inside it. A gzip file that ends early or is damaged gives the report of what was read, then exit 1 whatever `--fail-on` says. A file whose SQL ends inside a statement stops the columns of that statement's table, or every column if its table can't be told, as any unread statement does, and nearly always gets the warning that the dump looks cut short. A file with no SQL statement the reader recognises gives exit 1 and no report.

### Hash from a dump

`hash` reads a dump file too, as production's side. A masking tool that works from a dump to a dump, as myanon does, can then be checked with no server at all:

```
prodmask leak-check key --out leak.key
prodmask leak-check hash --dump prod.sql.gz --key-file leak.key --out shop.leakhashes.json
myanon -f myanon.conf < prod.sql > masked.sql
prodmask leak-check compare --dump masked.sql --key-file leak.key --hashes shop.leakhashes.json --fail-on high
```

The file is read three times, plain or gzip, so it takes a path: `-` is refused, and so is `--timeout`. The first two passes are those of [`scan --dump`](dump-check.md), so the same columns are flagged. The third keeps the sample, as `hash` does on a server, with nothing but keyed hashes left of it:

- a table of 3,000 rows or fewer is sampled whole, and its columns are marked exact;
- a larger table is sampled at every k-th row in file order, where k is its rows divided by 3,000, rounded up;
- for each flagged key of a key/value table, up to 3,000 of its values are sampled the same way over that key's rows, so a key of 3,000 rows or fewer is read whole too;
- the values of one table that are hashed are limited to 64 MiB, so a table of very wide rows is sampled from its first rows only, with a warning.

The hash file has the same format as one made on a database, and its database is the dump's. The command ends with "Sampled up to 3,000 rows of each flagged table in the dump." on standard error. If the file holds several databases, `--database` picks one.

**Failing closed.** `hash --dump` has no gate of its own, so it uses `compare`'s:

- a statement of a sampled table that the reader couldn't read puts that table's columns in the file's left-out list as not read. `compare` counts them as unchecked, so `--fail-on` fails against that file;
- a statement that wasn't read, of a table of that database with nothing sampled, puts the table in the left-out list as not read too, since a column of it may have gone unflagged. `hash` still writes the file, and `--fail-on` fails against it until `--fail-except` names the table;
- a dump that [looks cut short](dump-check.md#a-dump-that-looks-cut-short) puts one line in the left-out list, `the rest of the dump`, as not read: the tables after its end were never scanned, so no column of theirs is in the file. The table the dump stopped in can be short of rows as well, and its columns still read as sampled whole. `--fail-on` fails against that file until `--fail-except "the rest of the dump"` says the file is what was meant, such as one piece of a split dump. A file that ends inside a statement looks cut short too, so it gets this line as well, if that statement's table can be told. The same words accept a cut in the dump `compare` reads: if that one should be whole, look for the line about it on standard error;
- a statement that wasn't read and whose table can't be told, an SQL mode the reader can't work out, or a file whose size or modification time changed while it was read, stops the command with status 1 and no file, since no sample can be trusted. An unread statement of another database than the one read costs nothing.

On a server, a login that isn't allowed to read the whole database puts one line in the left-out list, `the rest of the database`, as not read: the server doesn't name the tables and columns it leaves out, so none of them is in the file.

## The key

`prodmask leak-check key --out FILE` makes one: 32 random bytes, in hex, in a new file that only you can read, on systems with owner-only permissions. `openssl rand -hex 32` makes one too, but send it to a file you've made private first.

- A key is at least 64 hex characters. Passphrases are refused, because they're the one way a keyed hash can be guessed.
- No flag takes the key itself, so it stays out of process lists and shell history. It comes from `--key-file` or `$PRODMASK_LEAK_KEY`.
- The verbs' errors about flags and arguments don't repeat what you typed, in case the key went in the wrong place.
- The hash file holds a salt and a short check value, so `compare` can refuse a wrong key. It doesn't hold the key. A wrong key would otherwise read as a zero.
- Each file has its own salt, so one key used across checks, or across clients, gives unrelated hashes in each file. That doesn't protect a kept file: it stays testable for as long as the key lives.

## What counts

The same code reads both sides, so what a value yields on production it yields on staging, whether it's a whole column or sits inside JSON, PHP-serialized data or free text.

| Kind | Where it's looked for | Compared as |
|---|---|---|
| Email address | any flagged column | lower case. An apostrophe before the `@` reads as `'` where it's written as `’`, `''`, `\'` or an HTML entity such as `&#039;`, but not as `%27`, `´`, `` ` `` or `‘`. Such an address counts as two values, the whole one and the part after its last apostrophe, since a quote can stand right before an address. Domains reserved for examples, such as `example.com` and `.test`, don't count |
| Phone number | any flagged column when its layout says phone; any layout in a column flagged as phones | its digits, without a leading `00`. Under 8 digits, under 4 different digits, and runs such as `1234567890` don't count |
| IBAN | any flagged column | upper case, no spaces |
| National or tax ID | the whole value of a column flagged as that | upper case, without spaces, dots, dashes and slashes. At least 8 characters |
| Payment token | the whole value of a column flagged as that | exact, at least 12 characters |
| Password hash | any flagged column, and the whole value of a column flagged as that | exact |
| Secret, key, token, or password in a URL or Basic header | any flagged column, and the whole value of a column flagged as a secret | exact. A password needs at least 16 characters, as does a whole value. Test-mode keys and placeholders don't count |

Some flagged columns can't be compared, and the report lists them as left out: keys of a key/value table whose name can't be shown, findings about key names themselves, findings on some rows only, and key/value tables whose keys are stored as numbers, as in Magento's EAV tables.

## The odds

Sampling both sides wouldn't work: 300 rows each from a table of 100,000 share about one value even on a full real copy. So production is sampled and staging is read whole.

`hash` samples 3,000 rows per table. If a column holds `N` values, of which `L` are on staging, the chance of at least one match is close to `1 - (1 - 3000/N)^L`. In a table of 100,000:

| Real rows on staging | Chance of a match |
|---:|---:|
| 5 | 14% |
| 50 | 78% |
| 99 | 95% |
| 200 | 99.8% |

So the same zero means different things on different tables, and the report says what it means for each column: "about 98 real values would show 95% of the time; fewer may not", or, on a small staging table, "even if all 40 values here were real, this would catch it about 18% of the time".

**How the rows are picked.** The primary key's range is cut into 3,000 equal slices, and one row is read from a random spot in each. So a leak scattered through a table has the odds above, and a block is safer still: in a plain table, any unbroken run of rows covering two slices can't be missed, which is 67 rows in a table of 100,000. So "the last 90 days are real" can't slip through.

Some samples are weaker, and the report gives no odds for them, saying a copy of other rows reads as zero:
- a table with no single integer primary key, which gets its first 3,000 rows;
- a key with large gaps or tight clusters, where under half the slices find a row of their own, or rows sit far from their slices;
- a key of a key/value table on few rows, which gets one indexed lookup of its oldest 300, if its key column has an index;
- a sample a failed statement cut short.

A table under 3,000 rows is sampled whole, so its count is exact for the kinds above.

**A match can be chance.** Phone numbers and IDs are short enough that a masking tool making up realistic numbers can land on real ones. With 3,000 sampled and 1,000,000 values on staging, up to about 30 could match that way. The report says so on those lines, and if every match in a column could be chance, it says it can't tell either way. If no tool made those numbers, they're real.

From 10 matches up, on a spread sample, the report estimates the total: "1,860 of 3,000 (62%) · roughly 62,000 values in all". That's what tells a real 1% subset from a copy that kept a few real values: the subset matches 1% of the sample but holds about as many real values as it has rows.

## What it does to your databases

Both steps use the same read-only session as `prodmask scan`: one connection, read-only, in autocommit mode, with a server-side time limit on every statement, and with `sql_big_selects` on, so a low `max_join_size` on the server doesn't refuse a whole column's read. A row limit the server sets for every connection (`sql_select_limit`) is lifted in that session alone. One statement runs at a time, and no snapshot or lock outlives a statement. Besides the fixed statements its database driver sends as it connects, every statement either step sends is checked to be a read before it reaches the server.

**On production,** `hash` runs a normal scan, then samples what it flagged:
- a plain table takes 3,000 one-row reads by primary key, in 60 statements;
- a key/value table reads primary keys and keys only at 3,000 points, 10 rows each, then the values of the flagged rows by primary key, so 30,000 rows of keys at most, and, where the key column has an index, at most 300 more rows for each rare key.

**On staging,** `compare` reads only the columns in the file, whole:
- a table with a single integer primary key is read in chunks of 5,000 rows, each a statement of its own;
- any other table is one statement, under `--timeout`;
- a key/value table is read the same way, row by row by primary key, keeping only the flagged keys' values, so a rare key can't turn one statement into a long scan;
- text is cut on the server to 4,096 characters, as `scan` does, or 65,536 for a key/value table with a unique key column, the same on both sides.

Tables are read smallest first. There's no cap on a table's rows: a table is read whole, or the report says it wasn't. `--max-time` is the bound on the whole read. As a guide, about 230,000 rows a second were read on an idle local server with everything cached; a server reading cold pages can be 10 to 50 times slower.

Give it a user that can only read, as for `scan`.

## The gate

Without `--fail-on`, `compare` exits 0 unless it read nothing at all. With it:

| Status | When |
|---|---|
| 0 | Done, and `--fail-on` wasn't tripped |
| 1 | An error, or nothing read at all, or a column at or above `--fail-on` couldn't be checked in full, or the dump that was read looks cut short |
| 2 | Bad usage: a wrong or missing key, an unreadable file, or one made by another version |
| 3 | A sampled value at or above `--fail-on` turned up, even in a column read only in part |

`--fail-on` takes the same words as `scan`. Secrets are critical, since the exact production value is on staging, and every other kind is high. So `--fail-on high` means any kind, and `--fail-on critical` means secrets only.

**The gate fails whenever it couldn't look,** including when a column is missing on staging, since a renamed column would otherwise go unnoticed. That's status 1 for a column:
- stopped by a time limit or an error;
- not read because `--max-time` came first;
- not on staging;
- no longer readable, as a view or a binary column;
- whose production sample was cut short, or which production couldn't sample at all, with no match;
- on a table the scan couldn't read all of on production, since some of its columns may have gone unflagged;
- a rare key of a key/value table the sample couldn't reach.

It's status 1 as well, until `--fail-except "the rest of the dump"` is given, when the dump that's read [looks cut short](dump-check.md#a-dump-that-looks-cut-short), and while the hash file holds `the rest of the dump`, the line `hash --dump` leaves when production's dump does. So it is while the hash file holds `the rest of the database`, the line `hash` leaves when its login isn't allowed to read all of production, until `--fail-except "the rest of the database"` is given.

A match counts whatever its line says, including "all of these could be chance". `--fail-except` is the way out, and it's explicit: `--fail-except wp_options.option_value[store_phone]` for the shop's own phone number in a settings row, or a whole table dropped on purpose. The column is still read and reported.

`hash` exits 1 and writes no file if it finds nothing to hash, since an empty file would only give a zero.

## In CI

Run both steps in one job, with a key made for that job, so there's no secret to keep and no file to move:

```yaml
- name: Check staging for real production values
  env:
    PROD_DSN: ${{ secrets.PROD_DSN }}
    STAGING_DSN: ${{ secrets.STAGING_DSN }}
  run: |
    prodmask leak-check key --out "$RUNNER_TEMP/leak.key"
    prodmask leak-check hash --dsn "$PROD_DSN" --key-file "$RUNNER_TEMP/leak.key" --allow-email shop.example --out "$RUNNER_TEMP/hashes.json"
    prodmask leak-check compare --dsn "$STAGING_DSN" --key-file "$RUNNER_TEMP/leak.key" --hashes "$RUNNER_TEMP/hashes.json" --fail-on high
```

If one runner can't reach both databases, a CI artifact can carry the file, but it then sits on your CI vendor's storage, readable by anyone with read access to the repository. Keep the key out of it, in a CI secret both jobs read, and give the artifact the shortest retention your CI allows.

## Data protection notes

**This isn't legal advice.** It's what the tool does and what follows from it, for you and your data protection officer or lawyer to judge for your own case.

1. **The hash file comes from real people's data. Treat it as personal data,** wherever it goes, with the same limits as production.
2. **Anyone with both the key and the file can test a guess:** confirm whether an address from any list is in the sample, and try every phone number or ID. A kept file stays testable for as long as the key lives. Keep them apart. Run `compare` from a machine you trust, not on a staging box less protected than production. Delete the file when you're done. Don't commit it or attach it to tickets.
3. **ProdMask receives nothing:** no telemetry, no calls home. Where the file goes is up to you, as under [In CI](#in-ci).
4. **Running the check is a use of production data.** Record it however your process requires, with its lawful basis. If you run it on a client's database, do it on the client's instructions.
5. **Moving the file to another country may be a transfer** under Chapter V of the GDPR. Prefer one machine, or the same region.
6. **The report holds table, column and key names with counts, and no values.** A report with matches is a record that real data is on staging, unless every line says all its matches could be chance; then it can't tell either way. Take it to your data protection officer promptly: at least one EU controller has notified a regulator of a similar finding, in an Article 60 decision of the Estonian Data Protection Inspectorate. The tool doesn't decide what happens next.
7. **A zero doesn't show that staging holds no personal data.** See [What it can't tell you](#what-it-cant-tell-you).
8. **What else the files show:** the hash file alone shows flagged table and column names, table sizes and the staff domains you allowed. An address you allow on the command line sits in your shell history or CI config, though it's never written to the file or a report. Anyone who can write to staging and read reports can test a guess by watching the counts. On Windows the files don't get owner-only permissions; they take their folder's.
