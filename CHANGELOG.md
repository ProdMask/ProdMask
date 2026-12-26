# Changelog

These are the changes that can change a build's result: findings that appear, go away or change severity. A `--fail-on` gate that passed may fail after an upgrade, or the other way round. Each release's notes on GitHub have the rest.

## Unreleased

**A `scan --fail-on` gate that passed may now fail with status 1**, when the login isn't allowed to read the whole database: the server leaves out the tables and columns such a login has no right on, and doesn't say so. Until now the report was about the rest, without a word. The cure is `SELECT` on the whole database. For a login limited on purpose, `--fail-except "the rest of the database"` lets the gate pass, and the GitHub Action has a new input for it, `fail-except`. A hash file that `leak-check hash` makes with such a login holds a line for it, so `compare --fail-on` fails against that file until the same words are given there.

Phone numbers and national IDs are now found under more column names, in text and in `INT` and `BIGINT` columns: phones under names such as `contact_no`, `cell_number`, `mob_no`, `ph_num` and `landline`, IDs under names such as `aadhaar`, `cnic`, `dni`, `curp`, `cedula`, `nric`, `emirates_id` and `nic_no`. `gsm` and `viber` count as a phone's except in an `INT`, `national_identity` and a column named just `id_no` as an ID's in text only. Some names the scan knew in text it now finds in number columns too: `national_id` and `ssn_no` in an `INT` or a `BIGINT`, and `phone_num`, `tel_no`, `fax_no` and `whatsapp_number` in an `INT`. The values still decide: where they don't fit, such as numbers too short for a phone or an ID, the match is a low-confidence one, which no gate counts. On an empty table there's only the name, and the match counts. So a `--fail-on` gate that passed may fail, and a hash file for `prodmask leak-check` has to be made again to cover these columns. A name that ends in one of these, such as `company_contact_no` or `account_holder_cnic`, was a company's or a person's until now and is a phone's or an ID's. Where its values don't fit one, as names don't, it's now a low-confidence match, and a gate that failed for it may pass.

A column of dates whose name holds the word `birth`, such as `birth` or `birth_dt`, is now found as a birth date, unless the name says something else about a birth, as `birth_certificate_issued` does. So is a text column named just `birth`, where its values don't rule it out, as names of places do. So a `--fail-on` gate that passed may fail. `prodmask leak-check` doesn't compare birth dates, so a hash file needn't be made again.

Passwords under more names are found. `pass` at the end of a name that is a system's, one a module signs in to: `soap_pass`, `sms_provider_pass` or `ldap_bind_pass`. In a table of settings a module's or a provider's name may stand between, as in `sms/acme/pass`. `pass` alone, where the table or the setting above it names such a system and its settings or its connection: `sms_gateways.pass`, or `pass` in the array of `acme_sms_settings`. WordPress's `wp_options` and Magento's `core_config_data` hold only settings, so there the system's name is enough, as in `acme_sms`. And the word for a password in German, Spanish, Portuguese, Polish, French and Dutch: `passwort`, `kennwort`, `contrasena`, `senha`, `haslo`, `mot_de_passe` and `wachtwoord`. These are new findings, so a `--fail-on` gate that passed may fail, and a hash file for `prodmask leak-check` has to be made again to cover those of 16 characters or more. The starter config writes a rule for them, and `prodmask mcp` hides their values.

A JSON column or a setting named for its secrets, such as `credentials`, `acme_api_tokens` or `webhooks`, keeps its own finding beside those of the fields inside it. Until now one field that has a finding, such as a login's email address, dropped it, and a `pin` or a `key` beside that field was in no finding. This is a new finding, so a `--fail-on` gate that passed may fail. `prodmask leak-check` reads such a value whole only where it recognises nothing inside, and only up to 512 characters: a hash file has to be made again to cover those. A value with something it recognises, such as an email address or a phone number, still counts by that alone, so a `pin` beside a login's address isn't covered. The starter config writes `mask: "null"` for the whole value, above the rules for its fields, and `prodmask mcp` hides all of it, not only those fields.

A single password that is one word or one number, such as `sommerferien` or `48151623` under `acme_password`, is now a medium finding, also inside a setting's array. Until now it was among the low-confidence matches, which aren't shown. It counts only where the name ends in the word for a password, and a value that names a mode or a type, such as `required`, `string` or `auto`, stays out, in English and in the six languages above. So a `--fail-on medium` gate that passed may fail, and the starter config writes a rule for it, where it had one in a comment. Where nothing but such words is stored, in any letter case, they no longer count as passwords, so a critical finding on `Default` or `Required` goes away, and a gate that failed on one may pass.

Keys that say in their name that they are secret are found: `encryption_key`, `shared_key`, `passkey` and `pass_key`, and an application's password written `app_pass`. As under `api_key`, the finding is high whatever the value, except a switch such as `1` or `no`, so one that only refers to a key, such as a key's ARN, is found too. An `app_pass` is weighed as `app_password` is: critical where it's typed as is. These are new findings, so a `--fail-on` gate that passed may fail, and a hash file for `prodmask leak-check` has to be made again to cover those of 16 characters or more. The starter config writes a rule for them, and `prodmask mcp` hides their values.

A password under a name that ends in `pass` is found in every table but one of tickets or events, as in Dolibarr's `adherent.pass` or a module's `acs_pass`, and so are `pass_crypted`, `pass_md5` and `prev_pass1`. A name with a word that makes it something else, such as `season_pass` or `low_pass`, stays out. Until now `pass` alone counted only in a table named for people, logins or a system. A pass can also be a ticket or a test's result, so the values decide: at least a quarter of them must be hashes, or look typed as passwords, with six characters or more, a small letter and a digit among them. These are new findings, so a `--fail-on` gate that passed may fail, and a hash file for `prodmask leak-check` has to be made again to cover those of 16 characters or more. The starter config writes a rule for them, and `prodmask mcp` hides their values.

The starter config now comments out the rule for every secret found by its format alone, such as a map's key in one page, unless a foreign key joins its column to one that has a rule. Until now it did so only eight levels deep in a stored value, and elsewhere wrote a live `null` that emptied the column in every row, all pages for one key. If your `prodmask.yml` has a `"null"` marked `secret, key or token` on a column that holds texts, comment it out: Pro clears the secret itself.

Text columns joined by a declared foreign key of one column now get one mask where the starter config wrote two, or one that the column at the other end can't take: `hash` at each end that has a finding. Binary columns do too, where both would hold the same hash, such as two of one type and width. Where that changes a column's mask, a note names the other column. An API key held in a primary key, and in the column that points at it, got `hash` and `null` until now, so no row of one would have matched a row of the other in a copy. This adds no finding and changes no severity, so no `--fail-on` gate changes its result; the masks in a report and in a starter config can.

Where such a foreign key joins a column the scan keeps, such as a country code, to a column with no finding, or with only a low-confidence one, that column now gets the same finding, with `keep`. It has the severity of the one it comes from, so a `scan --fail-on` gate that passed still passes, and the counts of findings change. `leak-check hash` now samples that column too, and counts only what it recognises in the values themselves, such as an email address: codes and names of places add nothing. **So a `leak-check compare --fail-on` gate that passed may fail** once its hash file is made again, where such a column holds email addresses: with status 3 if staging still has them, and with status 1 if staging has no such table.

A password column in a unique index, such as the one that holds Matomo's API tokens, now gets `hash` in the starter config. It got `staging_password` until now, which gives every row the same password, so a copy couldn't fill the index. The staging password doesn't log in there. This adds no finding and changes no severity, so no `--fail-on` gate changes its result.

On Laravel, a table named `sessions`, `jobs`, `failed_jobs` or `cache` is now taken for Laravel's own only when it has that table's columns. Until now the starter config emptied an app's own table with such a name, such as a job board's `jobs`, and a `queue` column in it made its rows count as queued jobs. Links by type and ID are now found where the ID is part of a longer primary key, as in the role tables of spatie's and Laratrust's packages.

`leak-check compare --dump --fail-on` now fails on every dump that looks cut short: with status 1, or with 3 as before when a real value at or above `--fail-on` turns up. Until now it could pass one, such as where the dump stopped once every column the hash file names was read. For a file cut on purpose, `--fail-except "the rest of the dump"` accepts the cut, as in `scan --dump`. A command that already has those words, for a hash file made from a cut dump, accepts a cut in the dump it reads too, so there such a dump can still pass, now with a line on standard error. A table that's stopped or not in the dump still needs its own name.

Laravel's queues, Magento's cron jobs and WooCommerce's scheduled actions with equal counts are now listed in the order of their names. Until now the server chose their order, and with it which three a report names, so two scans of the same data could give different reports. A `--fail-on` gate's outcome doesn't change.

## v0.19.0

On a server that sets `sql_select_limit` for every connection, `prodmask scan` and `prodmask leak-check` now lift it in their own session. Until now their reads without a `LIMIT` of their own ended early there, with no error. Findings can appear, and a `--fail-on` gate that passed may fail. If production is such a server, make the hash file for `leak-check` again: one made by an earlier version can miss tables and values.

On WooCommerce, scheduled subscription renewals are found even when they aren't among the ten most common waiting actions. Their finding is critical, so a `--fail-on` gate that passed may fail.

A live payment gateway on WooCommerce, or a live payment method on Magento, is found even where hundreds of other settings match the same read, such as one for every shipping method of every zone. On Magento, a method that is live at the default scope or at one website is found when another scope has it in sandbox. One that is off where it is live, and on only in sandbox, is no longer reported: the scan mixed the two scopes. Plugin settings that send email to staff are looked for among 500 names, not 50. So a `--fail-on` gate that passed may fail, and on Magento one that failed may pass.

**A `scan --fail-on` gate that passed may now fail with status 1**, when the scan couldn't look: no table was listed, a read of a table failed, or a platform read failed that could hide a finding at or above `--fail-on`. A longer `--timeout` cures reads that time out. With `--dump`, a file that holds no tables of the database, or only views, fails too.

An email address with an apostrophe before its `@`, such as `sean.o'brien@…`, is now read whole in text, whether the apostrophe is straight, curly, doubled, after a backslash or an HTML entity such as `&#039;`. `prodmask leak-check` compares both the whole address and, as before, the part after its last apostrophe: a hash file made by an earlier version still matches, and one leaked address counts as two values. `--allow-email` now keeps such an address out, so a gate that failed on a staff address may pass. `prodmask mcp` replaces the whole address. `prodmask scan`'s findings don't change.

More keys that read as records about people show as `(key hidden)`: a key shaped like data, such as an email address, a name with a space or a hash, now counts among the two that make a level hide its keys. So in `{"jsmith": {"email": …}, "Ana Doe": {"email": …}}`, `jsmith.email` now shows as `(key hidden).email`. As in v0.18.0, a column can have fewer findings, a JSON report saved by an earlier version can differ in those paths, and a `--fail-on` gate's outcome doesn't change.

Number columns joined by a foreign key, declared or confirmed by the values, now get one finding with one mask, so that a masked copy's rows still match: a column that had none takes the finding of the one it's joined to, unless that finding's mask empties the column, as a birth date's does. Where the column the others point at is an `AUTO_INCREMENT` key, the numbers are references, and a finding on them falls to low confidence. So they are where it's only named an ID, unless the values fit the finding or its name is a national ID's. An `INT` and a `BIGINT`, which only their values can join, may still not match in the copy. So a `--fail-on` gate that passed may fail, and one that failed may pass. If your `prodmask.yml` keeps one end of such a link with `keep`, keep the other end too: with only one end replaced, the rows no longer match. A `leak-check` hash file has to be made again to cover the same columns.

A primary key stored as a number, such as `msisdn`, is now judged by its name, unless the server fills it (`AUTO_INCREMENT`), and `prodmask mcp` replaces such keys. These are new findings, so a `--fail-on` gate that passed may fail, and a hash file for `prodmask leak-check` has to be made again to cover them.

The starter config now writes `null`, not `keep`, for a card's security code, such as `cvv`, `cvc` or `card_verification_code`. Some of those names are new high findings, `card_verification_code` and Magento's `cc_cid_enc` among them, so a `--fail-on` gate that passed may fail. A column that only says how a check of the code went, such as `cvv_result`, is now a low finding, so a gate that failed on one may pass. `card_code` stays a high finding with `keep`, since gift and customer cards use that name too.

National IDs in `INT` and `BIGINT` columns, such as `ssn` or `cpf`, and phone numbers in `INT` columns, such as `phone` or `msisdn`, are now found: high findings where the values fit, low-confidence ones where they don't. So a `--fail-on` gate that passed may fail, and a hash file for `prodmask leak-check` has to be made again to cover them.

The starter config now comments out the rule for a secret found by its format alone eight levels deep in a stored value, such as a webhook address in a page builder's nested sections. The scan's paths end there, so its `null` emptied everything below, the page's text too. If your `prodmask.yml` has such a line, delete it. The report still lists the finding.

A dump that looks cut short now fails `scan --dump --fail-on`, and can fail `leak-check compare --fail-on`, since tables and rows may be missing from it. That's a dump under the first line of `mysqldump`, `mariadb-dump` or `mysqldump-php` that neither puts its saved settings back nor ends with `-- Dump completed`, and nearly any file that ends inside a statement. The scan ends with status 1 on it when it found nothing at or above `--fail-on`. Until now it could end with 0, such as where the dump stopped between two statements, or inside an `INSERT` into another database's table. `leak-check hash --dump` lists `the rest of the dump` as not read, and `leak-check compare --dump` reports the columns of the table the dump stopped in, and of any table it creates and holds no row of, as stopped.

For a file cut on purpose, such as one piece of a split dump, `--fail-except "the rest of the dump"` lets the gate pass in `scan --dump`, where the flag is new, and in `compare` against such a hash file. A finding or a statement that wasn't read still fails the scan. `compare --dump` doesn't take those words for the dump it reads. There you name each table that's stopped or missing, and then a real value found in one of them doesn't fail the gate either.

`scan --dump` and `leak-check` read the dumps of `mariadb-dump` 10.5.25, 10.6.18, 10.11.8, 11.0.6, 11.1.5, 11.2.4, 11.4.2, 11.5.1 and 11.6.0. They refused them as not a dump, because the first line those releases write was taken for a client command. So a check that ended with status 1 on such a file now gives its result.

A product's barcode, 13 digits written together with no other number beside them, is no longer read as a card number. About one in ten of those that start with 4, such as Germany's and Japan's, passed for one of Visa's old 13-digit numbers. So a text that mentions such a barcode no longer gets a finding for it, nor does a column where at least half of the values are such barcodes, and a column named for card numbers that holds barcodes, such as a loyalty card's, falls from critical to low: a `--fail-on` gate that failed on one may pass. `prodmask mcp` shows them. About one in ten of Visa's old numbers ends in a barcode's check digit too, and is no longer found when its 13 digits are written together.

## v0.18.2

`prodmask scan` warns about a table whose columns the server doesn't list, such as one the login can't read, and `leak-check hash` leaves that table out as not read. So a `compare --fail-on` gate that passed may fail.

In a Laravel app that keeps its cache in the database, `cache.value` now has a finding, cached application data. The scan used to read that table as key/value and dropped it.

## v0.18.0

Findings under keys that read as records about people, such as a map keyed by logins, `{"jsmith": {"email": …}, "adoe": {"email": …}}`, show each key as `(key hidden)`, as in `(key hidden).email`, with one finding per path and kind of data, the strongest, so a column can have fewer findings. The starter config writes a note in place of their rules, and `prodmask mcp` replaces those keys in the rows it returns. [docs/config.md](docs/config.md#keys-the-scan-doesnt-show) says which keys hide and which still show. A JSON report saved by v0.17.0 and one saved by this version differ in those paths for the same data, so a script that compares reports across the upgrade sees them change once. The highest severity doesn't change, so neither does a `--fail-on` gate's outcome.

## v0.17.0

Adds `prodmask scan --dump FILE`, `prodmask leak-check compare --dump FILE` and `prodmask leak-check hash --dump FILE`, a new input: a SQL dump file in place of a database. Findings and severities on a database don't change.

## v0.14.0

A DSN that named a charset other than utf8mb4 is now read as utf8mb4, so values that charset couldn't hold are judged as they're stored, and findings in them can appear. Session variables in a DSN, such as `?sql_mode=…`, are now ignored, with a warning, so findings that depended on one can change. On a server with a low `max_join_size`, reads it used to refuse now run, since the session turns `sql_big_selects` on, and findings in them can appear.

## v0.12.0

Adds critical findings for passwords in Go driver DSNs with no scheme, such as `app:…@tcp(db:3306)/shop`, in URLs whose scheme has capitals or an underscore, such as `MYSQL://` or `pdo_mysql://`, or whose user is over 64 characters, and for passwords that hold a `/`, `?`, `#` or `'`, as in `mysql://app:…/…@db/shop`. A password of one character repeated no longer counts past ASCII either, such as `…`, and neither does a password whose `tcp(…)` address is at a host reserved for examples, as in `mysql://app:…@tcp(db.example.com:3306)/shop`.

In free text, it adds medium findings for a phone number with one digit after the country code, such as `+33 6 12 34 56 78`, or followed by other digits, as in `+14155550123 2024-01-02`. A date or an IP address with a plus in front no longer counts as a phone number, and neither does an ISBN with a plus in free text.

## v0.11.0

Adds critical findings for passwords in URLs at an IPv6 host, an empty host or a template such as `${DB_HOST}`, at a name that only looks reserved, such as `db.test_env` or `db_1.example.com`, and in URLs that a later address at a reserved host hid, as in `mysql://app:…@db.internal.shop,ops@example.com`. It adds one for a password that isn't ASCII beside a key in a Basic credential. A placeholder word in parentheses, such as `(password)`, no longer counts in a URL.

## v0.10.0

Adds critical findings for GitHub's stateless installation tokens, the long form an Actions `GITHUB_TOKEN` takes too. They had no finding before, or a high one after `Bearer` or `access_token=`.

## v0.9.0

Rates a key inside a Basic credential as that key, so one sent as the user is now found, and one sent as the password can fall from critical: a test-mode key to medium, a token whose mode can't be told to high. It adds critical findings for a Basic credential with no password whose user reads as a random key, and for passwords in URLs that start with a percent-escape such as `%40`, or whose user holds a plain `@`.

## v0.5.0

Adds critical findings for live keys in the new formats and for passwords in URLs and Basic headers, high ones for tokens whose mode can't be told and for `vendor_auth_code`, and medium ones for webhook names and test-mode keys. `sk-` findings on URL slugs go away.

## v0.4.0

Rates passwords stored as plain text critical.
