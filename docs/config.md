# prodmask.yml

`prodmask.yml` says how to copy a database for staging, development or tests: what each column, key and path should get in the copy, which tables to empty, and what to switch off.

- `prodmask scan --config-out prodmask.yml` writes a starter version from a scan's findings. Review every line: it is a starting point, not a guarantee.
- prodmask Pro reads the same file to make copies. `prodmask plan` turns it into `prodmask.lock`, which records the rule for every table and column, and for the keys it lists, and `prodmask copy` follows the lock.

This page describes every section, which ones the starter config holds, and how Pro reads them.

## Sections

| Section | In the starter config | Read by Pro |
|---|---|---|
| `version`, `database`, `platforms` | yes | `version` must be 1 |
| `tables` | yes | yes, plus two keys of Pro's own: `class` and `without_primary_key` |
| `relationships` | yes | to check text keys |
| `neutralise` | yes | what to switch off: each entry is matched to what answers it, and a copy applies that |
| `source`, `target` | no | where to copy from and to |
| `keys` | no | how fakes are derived |
| `staging_password_env` | no | the password staging logins get |
| `classes` | no | which rows are customer data, content, settings or transient |
| `rules`, `keep`, `public` | no | rules by pattern, values to keep, and public fields |
| `views` | no | views that read other schemas |
| `rewrite_urls` | no | where a copied site's URLs point |
| `evidence` | no | where a copy's signed evidence report goes, and the key that signs it |

Pro reads the file strictly:

- an unknown key, a wrong type or a bad value is an error that names the line;
- YAML anchors, aliases, tags and duplicate keys are refused;
- the file may be at most 1 MB.

Errors about the file never quote what you wrote in it. They give the line, where in the file in plain words, and what is wrong.

Column names match whatever their letter case, as MySQL's do. Table names match as the server's `lower_case_table_names` says.

## An example

```yaml
version: 1
database: shop
platforms: [wordpress, woocommerce]

source: { dsn_env: PRODMASK_SOURCE_DSN, password_env: PRODMASK_SOURCE_PASSWORD }
target: { dsn_env: PRODMASK_TARGET_DSN, allow_hosts: [staging-db.internal] }
keys: { mode: stable, key_env: PRODMASK_MASK_KEY }
staging_password_env: PRODMASK_STAGING_PASSWORD

classes:
  wp_my_plugin_log: transient
  wp_posts:
    - { where: "post_type = 'event' AND post_status = 'publish'", class: content }

rules:
  - { match: "*.billing_vat_number", rule: hash }
  - { match: "wp_postmeta[_my_plugin_*]", rule: redact }
keep: [ "wp_options[my_theme_layout]" ]
public: [ "wp_my_reviews.author_name" ]
views: { keep_cross_schema: [ v_orders_with_stock ] }

tables:
  wp_users:
    columns:
      user_email: fake_email  # email address, high confidence
      user_pass: staging_password
  wp_usermeta:
    key_column: meta_key
    value_column: meta_value
    keys:
      billing_phone: fake_phone
      "um_cache_userdata_*": delete
  wp_woocommerce_sessions:
    action: truncate
```

## Masks

Each rule in `tables`, `rules` and `rows` names one of these:

| Mask | What the copy writes |
|---|---|
| `keep` | the value as it is, except that secrets, and the customer details Pro finds in kept text, are replaced |
| `null` | NULL; in a NOT NULL column, the type's empty value. Not for a NOT NULL column of a unique index (see [Unique values](#unique-values)) |
| `empty` | the type's empty value: `''`, `0`, a zero date, JSON `null`. Not for a column of a unique index (see [Unique values](#unique-values)) |
| `delete` | in a key/value table, no row at all |
| `hash` | a keyed hash of the value, as lower-case hex |
| `redact` | generated text of about the same length |
| `fake_email`, `fake_phone`, `fake_name`, `fake_first_name`, `fake_last_name`, `fake_username` | a generated value of that kind |
| `fake_street`, `fake_postcode`, `fake_city`, `fake_company` | a generated address part or company name |
| `fake_iban`, `fake_ip`, `fake_user_agent`, `fake_date` | a generated IBAN, IP address, browser user agent, or a date moved by up to a year (one that reads either way, such as 05/06/1990, moves by whole years); a time of day other than midnight is replaced too |
| `test_card` | a card number payment providers publish for testing; in a unique column, a valid number that starts as one does |
| `fake_number` | a generated number of the original's shape, within the column's range, for a number column (see below) |
| `staging_password` | the staging password, hashed the way the original was. Not for a column of a unique index (see [Unique values](#unique-values)) |

Pro also reads `keep_if_integer`, `keep_if_decimal`, `keep_if_date`, `keep_if_boolean` and `keep_if_uuid`: the value is kept when it has that shape, checked value by value, and gets its row's default otherwise.

Generated values fit the column. Emails use the reserved domain `example.com`. Phones keep their layout and use fiction ranges where they can: 07700 900xxx for UK mobiles and 555-01xx for North American numbers. Other phone numbers, and those in unique columns, are random numbers that look real. A phone or card column's value keeps only its number's layout: any text beside the number is dropped. IP addresses come from the ranges reserved for documentation, and for unique columns from 198.18.0.0/15, which is reserved for benchmarking and never routed. An INT UNSIGNED or BIGINT column that holds IPv4 addresses as numbers, as `INET_ATON` writes them, gets numbers too. Where a generated value can't fit its column, such as an email in a column of one character, the starter config writes `hash` instead, with a comment that says why.

A card's security code, such as `cvv` or `card_verification_code`, gets `null`, since nobody may store one after the payment. The card's last four digits, expiry date and type get `keep`.

A number column takes only numbers. Where the data's own fake isn't one, such as a postcode stored as an `INT`, or an account number or an IMEI stored as a `BIGINT`, the starter config writes `fake_number`, with a comment that says why. Pro does the same for the rules it chooses itself: a fake that can't fit its column becomes `fake_number` in a number column, `hash` in a text or binary one, and `null` in the others, and the lock says so. A rule you write that can't fit is your own: `prodmask plan` names the column and the line until you change it.

Number columns joined by a foreign key, declared or confirmed by the values, get one rule, so that their rows still match in the copy: the best finding any of them has goes on all of them, unless its rule empties the column, as a birth date's does. The report's reasons say which column a finding came from; the starter config's comment doesn't. If you change the rule of one, such as to `keep`, change the others too. Where the column the others point at is an `AUTO_INCREMENT` key, the numbers are references, and a finding on them is written commented out. So they are where it's only named an ID, as `accounts.id` is, unless the values fit the finding or its name is a national ID's, such as `cpf`. Columns of two number types, such as an `INT` and a `BIGINT`, can only be joined by their values, and their rows may not match in the copy. A foreign key of two or more columns joins its number columns pair by pair. The scan gives no such rule to a link that depends on a type column, or to one that's only likely: there, write the same mask at both ends yourself. Where the type column names more than one table, put that mask in a `rows:` rule for the rows of the one type, since the others hold IDs.

Text columns joined by a declared foreign key get one rule too, and so do binary ones, unless the hashes they'd hold would differ, as in 32 and 64 bytes: then each column keeps its own rule. Where the starter config would write two, or one that the column at the other end can't take, each end that has a finding gets `hash`, which keeps equal values equal. An API key in a primary key is the usual case: a primary key can't be emptied, so it gets `hash`, and the column that points at it would get `null`. A city that points at a unique column is another, since `fake_city` makes too few different values for it. Where that changes a line's rule, its comment names the column at the other end. An end with no finding gets no line, and Pro gives it the rule of the end that has one. `keep`, as for a country code, is the exception: the starter config writes it at every end, so a lookup table keeps the codes its rows are found by. The scan doesn't do this for a foreign key of two or more columns, for a link that depends on a type column, or for one that only the values suggest.

A column is found by its name or by its values. The names the scan knows are English, with a few words of other languages for some kinds of data, such as some countries' own names for their national IDs. Under a name it doesn't know, a column is found only where the values show what it holds: email addresses, phone numbers written with a leading `+`, with brackets or in at least three groups (`210 555 0101`), IBANs, card numbers, keys, tokens and password hashes of a known format, IP addresses and a few other kinds with a form of their own. People's names, street addresses, dates of birth and plain numbers, such as a phone number or an ID written as digits only, aren't found there.

A number that is a table's primary key, such as `msisdn`, is found by its name only, since ordinary IDs can read as card numbers; values that don't fit the name still lower the finding. One the server fills (`AUTO_INCREMENT`) isn't judged. National IDs and phone numbers stored as numbers are found under names that say so, such as `ssn`, `cpf` or `phone`, where the values fit. Names that usually hold a reference or a flag there aren't, such as `tax_id`, or `mobile` in an `INT`.

## tables

The starter config writes one entry per table that needs a rule:

- `columns:` a mask per column;
- `key_column`, `value_column` and `keys:` for key/value tables, such as `wp_usermeta`, a mask per key or family of keys;
- `action: truncate` for a table the copy should empty, such as sessions and logs;
- under a column or key, a map instead of a mask when more is needed:
  - `mask:` the value's mask;
  - `paths:` masks for paths inside a JSON or PHP-serialized value;
  - `rows:` masks for some rows only, each with a `where` condition;
  - `name:` a rule for the key's own name, when the name holds personal data.

In a key/value table each key's rule decides its value. A rule for the value column itself, such as `meta_value` under `columns:` or the pattern `wp_usermeta.meta_value`, decides nothing there, and neither does one for the key column. Write the rule for the keys under `rules:`: `wp_usermeta[billing_phone]` for one, `wp_usermeta[*]` for every key the scan shows.

A `rows:` rule replaces the mask above it in the rows its condition matches:

```yaml
tables:
  wp_comments:
    columns:
      comment_author_IP:
        mask: fake_ip
        rows:
          - { where: "comment_approved = 'spam'", mask: empty }
```

Weak matches are written commented out, and so are suggestions such as emptying a table that looks like a cache. So is the rule for a secret found by its format alone, such as a map's key in one page or a webhook in one setting, unless a foreign key joins its column to one that has a rule: one such value is enough for the finding, and `null` would empty every other row's too. Pro clears the secret itself and keeps the rest.

Pro adds two keys under a table:

- `class:` the table's class (see [Classes](#classes));
- `without_primary_key: copy`, for a table with no primary key and more than 100,000 rows, which Pro won't copy without a rule (`class: transient` empties it instead).

### Patterns and paths

- In keys and in path segments, `*` stands for one or more characters that vary, such as a user ID: `"um_cache_userdata_*"`.
- A path segment that is exactly `*` stands for the keys at that level that aren't plain names, such as hashes, labels with spaces or data. Plain-named keys beside them keep their own rules. Stored keys never contain `*`.
- In paths, `[]` stands for each item of a list, or each numeric key of a map, such as a timestamp. `{}`, always last, stands for the keys of a map whose keys are data, such as email or IP addresses.
- An exact name wins over a pattern, more fixed characters win over fewer, and on a tie the earlier line wins.

`rules`, `keep` and `public` take patterns of the same kind, naming a column (`wp_users.user_email`), a key of a key/value table (`wp_usermeta[billing_phone]`), or a path inside a structured value (`wp_options[woocommerce_paypal_settings]:api_password`). In each part, `*` stands for one or more characters.

### Keys the scan doesn't show

A key name can itself be personal data. The scan hides a key that's shaped like data: an email address, an IP address, a UUID, a hash, a long token, a number of four digits or more, or any character but the letters a to z, digits, spaces and `_.:/-`. In a key/value table such a key shows as `(key hidden)`, and the starter config gets a comment saying what such keys hold, but no rule, since it can't name them without printing them. Inside a stored value it shows as `*`, or as `[]` for a number, the forms a rule's path uses for such keys. Where only part of a key looks like data, that part shows as `*`, as in `um_email_as_username_*`. You can still write a rule for a key you know by its exact name: Pro matches it without printing it. A pattern with a `*` passes by a key that shows as `(key hidden)`, whatever its rule: `wp_options[acme_lead_*]` doesn't reach a key `acme_lead_müller`.

Inside a stored value, keys can also hide by their siblings. Where two or more keys at one level each hold a finding at the same field, as in a map keyed by logins, `{"jsmith": {"email": …}, "adoe": {"email": …}}`, the keys read as records about people and show as `(key hidden)`, as in `(key hidden).email`. A key shaped like data counts as one of the two, though it already shows as `*`, or with one as in `user_*`: beside an email address, a name with a space or `user_10234`, the login `jsmith` hides. A whole number doesn't count, since the items of a list read the same. A key at that level whose own value holds a finding hides too. The scan decides over a column's sampled rows together, so a map with one login per row hides as well. A key that reads as a label counts toward its level but keeps its name: every word of it is a field word, such as `email`, `address` or `billing`, a word for a part of a record, such as `home`, `work`, `sender` or `recipient`, or a number, with at least one word from those lists, as in `billing_address_2` or `reply_to`. Where keys hide, the scan keeps one finding per path and kind of data, the strongest, and its reasons say how many keys it stands for at the outermost level that hides them, so a column can have fewer findings. No rule can name a key hidden this way, unlike `*`: the starter config writes a note in place of the rules, saying how many paths it found and what they hold, and `prodmask mcp` replaces such keys in the rows it returns. For that it goes by every finding inside a column's values, or a key's in a key/value table, where a report lists at most 25. A view isn't sampled, so there it goes by the rows it returns.

The rules work by shape and by siblings, so a key can name a person and still be shown. A key that reads as a word, or in a key/value table as words with spaces, is shown as stored, and so is an IP address after a dot or one that reads like a version number, as in `rl.203.0.113.5` or `1.2.3.4`. Inside a stored value, these keys still show:

- a lone record, `{"jsmith": {"email": …}}`, when no other key at its level holds a finding at the same field in any sampled row;
- a login beside numbers only, as in `{"jsmith": {"email": …}, "0": {"email": …}}`;
- keys whose findings sit at different fields, as in `{"jsmith": {"email": …}, "adoe": {"phone": …}}`;
- a map of plain values, `{"jsmith": "j@example.com", "adoe": "a@example.com"}`;
- logins mapped to lists, `{"jsmith": ["j@example.com"], "adoe": ["a@example.com"]}`;
- a login made only of label words and numbers, such as `admin`, `user2` or `new_user`, which reads as a label.

A key/value table keyed by full names shows them too. So a report can hold a customer's handle or name: read it for such keys before you share it. The other way round, labels can hide by mistake: a pair of labels the lists don't name, such as `left` and `right`, labels in another language, one unlisted label beside a listed one, such as `store` beside `billing`, or beside keys shaped like data, such as `defaults` beside hashes.

Pro doesn't print keys hidden by their shape either. In customer rows it replaces their names with keyed hashes and gives their values its default for customer data. In published content and settings, their values are kept, with the customer details Pro finds in them replaced. Under keys hidden by their siblings, Pro gives values the same defaults, since the starter config has no rule for them.

## Classes

Pro gives every row a class, and the class decides what the copy does with values no rule covers:

| Class | Default |
|---|---|
| customer | values are replaced: text with generated text, structured values with the same structure and generated leaves, other types with NULL or the type's empty value |
| content | values are kept, except that secrets are cleared and the customer details found in them replaced |
| config | as content |
| transient | the copy has no rows |

Numbers, dates, enums and key columns are kept in every class, unless a rule says otherwise. So a phone number stored as a number, or a date of birth, stays as it is unless a rule names the column or the scan finds it by its column's name, and the scan knows column names mostly in English.

**WordPress** comes with its classes:

- `users`, `usermeta`, `comments` and `commentmeta` are customer data;
- `options` and `sitemeta` are settings, except transients (`_transient_*`, `_site_transient_*`), which the copy drops;
- `terms`, `term_taxonomy`, `termmeta`, `term_relationships` and `links` are content;
- tables the preset empties, such as WooCommerce sessions, logs and API keys, are transient;
- `posts` is decided row by row, by these rules in order:
  1. attachments and revisions with a parent take their parent's class;
  2. attachments without a parent are content, unless they are trashed or private;
  3. block theme parts, menu items and field groups (`wp_template`, `wp_template_part`, `wp_global_styles`, `wp_navigation`, `wp_block`, `wp_font_family`, `wp_font_face`, `nav_menu_item`, `acf-field-group`, `acf-field`, `custom_css`) are content;
  4. published posts, pages and products are content, and so are published and private product variations;
  5. everything else is customer data: orders, drafts, private posts, privacy requests, form entries and every post type no rule names;
- `postmeta` rows take their post's class.

**WooCommerce**, **Magento 2** and **Laravel** come with their classes too:

- WooCommerce, beside WordPress's own tables:
  - orders, with their addresses, items and lookups, customers, download permissions, the download log, stock notifications and scheduled actions are customer data;
  - product and category lookups, product attributes and download directories are content;
  - tax rates, shipping zones, webhooks and admin notes are settings, with the webhooks' secrets and delivery URLs cleared;
  - sessions, REST API keys, saved payment methods, reserved stock, rate limits and the other logs are transient.
- Magento 2:
  - customers, their addresses, quotes, orders, invoices, shipments, credit memos, reviews, newsletter subscribers and admin accounts are customer data;
  - products, categories, stock, CMS pages and blocks, URL rewrites, email and newsletter templates, checkout agreements and variables are content;
  - configuration, stores, attributes, customer groups, order statuses, taxes, cart price rules, themes and layouts are settings;
  - sessions, tokens, visitor and report logs, caches, queue messages and cron jobs are transient.
- Laravel:
  - `users`, `notifications` and Cashier's subscriptions are customer data;
  - `migrations`, `roles`, `permissions` and Passport's clients are settings, with the clients' secrets cleared;
  - sessions, password resets, API tokens, queue jobs, the cache, and Telescope's and Pulse's records are transient.

Any other table is customer data. `prodmask plan` lists the tables and post types that fell to customer data, with row counts, so you can see what to change.

`classes:` sets a class for a table, or row rules for it, which come before the preset's:

```yaml
classes:
  wp_my_plugin_log: transient
  wp_posts:
    - { where: "post_type = 'event' AND post_status = 'publish'", class: content }
```

Row rules replace the class Pro gives a whole table: the rows none of them matches are customer data. To keep the other rows of a content table as content, add a rule that matches them.

### Published content

Content is copied as the live site shows it. Customer details found in it, such as a customer's name quoted on a testimonials page, an email address or a phone number, get generated values that link to nothing else in the copy. Every email address, IBAN, card number, IP address and phone number in a phone's layout found there is replaced, the site's own included, since a copy can't tell them apart. A card number, or a phone number without `+` or brackets, isn't read as one where a letter or an underscore touches it, as in `pay_4111111111111111`, since many order and payment IDs look like one by chance; a customer's own phone is found there too.

The starter config's `tables:` rules were written from findings, not for published pages. So in content and settings rows:

- a `tables:` rule that generates a value (a `fake_*` mask, `redact`, `hash`) gives way to the content default: the page is kept, and the details found in it are replaced;
- a `tables:` rule that keeps or removes a value (`keep`, `keep_if_*`, `null`, `empty`, `delete`) applies as written;
- rules under `rules:`, `keep:` and `public:` apply as written in every row, so that is where to override the content default on purpose.

`prodmask plan` lists every rule that gave way.

**Public fields** are values the live site shows, such as the names of comment authors and of the users who write posts. Their generated values link to nothing else either. Name your own in `public:`.

**Settings keep their names.** A setting's name is copied as it is, even when it holds a customer's handle; its value follows the settings default.

## Rows: the where grammar

`rows:`, `classes:` and the scan's row rules select rows with a small grammar: columns, literals, comparisons, `IN`, `IS NULL`, `AND`, `OR`, `NOT`, and `NOW()` with `INTERVAL`.

```text
post_type IN ('shop_order', 'shop_order_refund') AND post_status <> 'trash'
post_date < NOW() - INTERVAL 2 YEAR
```

- **Operators:** `=`, `!=`, `<>`, `<`, `<=`, `>`, `>=`, `[NOT] IN (…)`, `IS [NOT] NULL`.
- **Literals:** quoted strings (with `''` and backslash escapes, as MySQL reads them by default), integers, decimals, `NULL`, `TRUE` and `FALSE`.
- **Columns** are bare or in backquotes, and must be columns the copy reads. Generated columns are refused.
- **Units:** `SECOND`, `MINUTE`, `HOUR`, `DAY`, `WEEK`, `MONTH`, `YEAR`.
- **Limits:** 4 KB of text, 32 levels of nesting, 256 items in an `IN` list.
- No subqueries and no other functions.

Pro evaluates conditions itself, on the rows as they are before anything is replaced, with SQL's rules for NULL: a row matches only when the condition is true.

- Numbers compare as numbers. Comparing a number column with a string, or a text column with a number, is refused.
- Dates compare as dates. `NOW()` is the moment the copy's snapshot starts, in UTC.
- Text compares either exactly or ignoring case and accents, and `<`, `>` and the like are refused on text. Which one depends on which way is safe:
  - a rule is **protective** when matching more rows is safer: rules that make rows customer data or transient, and row masks that replace or remove values. Its tests match ignoring case and accents, so `post_status = 'Private'` matches `private` too;
  - every other rule is **permissive**, such as one that makes rows content or keeps values. Its tests match exactly;
  - under `NOT`, it's the other way round, so a permissive `post_status <> 'Private'` still leaves out `private`.

  Ignoring accents drops letters outside the Latin alphabet, so in a protective rule a Greek or Cyrillic literal matches any value written only in those letters. That matches more rows, which for a protective rule is the safe side.

When later versions use the same grammar to select rows on the server, such as the root rows of a subset, the server's collation decides how text compares. This page will say so where it applies.

The scan's `relationships:` and `neutralise:` entries also have a `where`, but it isn't this grammar: in `relationships:` it is the type column and value of a polymorphic link, and in `neutralise:` the table and setting to change. The type value is sampled from the data, so it's written as stored only when it reads as a class name or a plain word; otherwise it's written as `(type hidden)`, which stands for the value and doesn't match it.

## source and target

```yaml
source: { dsn_env: PRODMASK_SOURCE_DSN, password_env: PRODMASK_SOURCE_PASSWORD }
target: { dsn_env: PRODMASK_TARGET_DSN, password_env: PRODMASK_TARGET_PASSWORD, allow_hosts: [staging-db.internal] }
```

`dsn_env` and `password_env` name environment variables, so DSNs and passwords never sit in the file. `prodmask copy`'s flags take precedence, and `--allow-host` adds to `allow_hosts`. Changing these needs no new plan.

## keys

```yaml
keys: { mode: stable, key_env: PRODMASK_MASK_KEY }
```

Each generated value is derived from the original with a keyed hash, so the same email gets the same fake in every table and every column.

- **`mode: stable`** uses a key you keep. The same data then gives the same copy every time (with `staging_password_env` set, so the staging password is the same too), which keeps test fixtures, screenshots and bug reports working across refreshes.
- **`mode: per_run`** uses a new random key for each copy, which is never written anywhere, so no copy's fakes can be matched with another's.

The key is 32 random bytes, written as `pmkey1.` and 43 more characters. `prodmask keys new --out FILE` writes a new one to a new file and prints only its fingerprint. Give it to Pro through the variable `key_env` names (`PRODMASK_MASK_KEY` by default) or with `key_file`. Keep it out of the repository, in a folder only you can read: on Windows the file takes its folder's permissions.

The lock holds a **scope**, a random value the first `prodmask plan` creates, which every later plan keeps. Fakes depend on the key and the scope together, so two projects that share a key still get different fakes. Don't edit or regenerate the scope: every fake would change. `plan` and `copy` warn before anything would change every fake: a new scope, a different key, a change of mode, or new word lists.

## staging_password_env

Staging logins get one password, so you can log in as anyone:

- from the variable `staging_password_env` names, which must not be empty;
- otherwise generated for each copy, 20 letters and digits.

Columns with the `staging_password` mask, such as `wp_users.user_pass`, get a hash of it in the format the original used: phpass, bcrypt, WordPress's `$wp$` bcrypt, or MD5 for legacy WordPress hashes. Other formats get bcrypt. A column that holds passwords as plain text gets the staging password as plain text. In settings, passwords are service credentials, not logins, so they are cleared instead.

WordPress pages protected by a password get a password of their own, derived from the staging password, so the pages' passwords don't reveal the staging password.

A generated password is printed only when the copy runs in a terminal, and not in CI. Otherwise `--staging-password-file` is required, and the passwords are written to that file before anything is copied. Git Bash's terminal on Windows doesn't count as one, so runs there need the file too. On Windows the file takes its folder's permissions.

## rules, keep and public

```yaml
rules:
  - { match: "*.billing_vat_number", rule: hash }
  - { match: "wp_postmeta[_my_plugin_*]", rule: redact }
keep: [ "wp_options[my_theme_layout]" ]
public: [ "wp_my_reviews.author_name" ]
```

- `rules:` gives a mask to every column, key or path a pattern matches. Two cases to know: a key of a key/value table that shows as `(key hidden)` takes only a rule that names it exactly ([Keys the scan doesn't show](#keys-the-scan-doesnt-show)), and the key column and the value column of a key/value table take none, since each key's rule decides there ([tables](#tables)). A rule for a path covers a text or a number at exactly that path, not what lies below it. Only a path of eight parts, where the scan's paths end, covers all that lies below it. A rule for the whole column or key covers everything in it.
- `keep:` keeps values as they are. Kept text is still checked for secrets and for the customer details Pro looks for. A secret, a password hash, a payment token or session data is never kept in customer rows, whatever a rule says.
- `public:` marks values the live site shows, which get generated values that link to nothing else.

Which rule decides a value, first match wins:

1. `prodmask.yml`: a `rows:` rule whose condition matches; the field's own rule under `tables:`; then `rules:`, `keep:` and `public:`.
2. Pro's presets for the platform.
3. The scan's confident findings, their row rules first.
4. The type: numbers, dates and key columns are kept.
5. The row's class default.

## views

```yaml
views: { keep_cross_schema: [ v_orders_with_stock ] }
```

A copy leaves out views that read other schemas, since they would read the other schema's real data on the target. A view listed here is kept when every schema it reads exists on the target, as a copy that is complete and masked, and the target isn't the source's server. Otherwise it is left out, and the copy says why.

## neutralise

The starter config lists here what a copy could still do to real people: send mail, take live payments, fire webhooks, run scheduled jobs. Each entry has a `kind`, a `where`, a `why` and a `fix`.

Pro matches each entry to what answers it, by its `kind`, its `where` and its `fix` as written, so leave `fix` as the scan wrote it. Pro's presets have those answers, and a copy applies them whether or not the file lists them: gateways to test mode, mail plugins' settings removed, webhooks disabled, pending scheduled actions cancelled. `prodmask plan` lists each one, with how to restore what it turned off on staging.

- An entry that matches nothing Pro knows gets a blunt answer where one is safe: the setting removed, or a customer table emptied. Otherwise the plan is blocked, and says which line.
- A `keep` of exactly what one of these writes blocks the plan too, naming the line.
- An entry whose table the database no longer has has nothing to do, and the plan says so.

## rewrite_urls

```yaml
rewrite_urls:
  - {from: "https://shop.example", to: "https://staging.example"}
```

points a copied site at its staging address. Pro only; the scan doesn't write it. It isn't part of what `prodmask plan` decides, so changing it needs no new plan.

- `from` and `to` are absolute `http` or `https` URLs with a host, a name or an IP literal, and an optional port and path. They can't hold a user, a password, a query or a fragment, and a non-ASCII host is written in its `xn--` form.
- There can be up to 64 entries, and their `from`s must differ: either scheme matches, and hosts compare without regard to case.

A `from` matches its URL with either scheme or none (`//shop.example`), written plainly, JSON-escaped or percent-encoded, with the same port, or none where it has none. It must end the host or the path, so `https://shop.example` doesn't match `https://shop.example.org`. The longest `from` goes first, and what's written is in the form it replaces.

`rewrite_urls` leaves `posts.guid`, key names, numbers and generated values alone. A cell the rewrite doesn't fit is written without it, and the copy warns, naming the column. So it does for an entry that matched nothing, and for a WordPress or Magento copy with no `rewrite_urls`, which still points at production.

In a WordPress network, every site but the main one is renamed `site<N>`, by its `blog_id`, with or without `rewrite_urls`, since a sub-site's address can be a person's name. An entry that names a site's own URL decides where that site goes, and the rest of its addresses go there too. A rename never skips: it reaches `posts.guid` too, and a cell where one can't be written gets the customer default, with a warning naming the column.

## evidence

```yaml
evidence:
  dir: evidence                      # where reports go; made if missing
  key_env: PRODMASK_EVIDENCE_KEY     # or key_file: path to the OpenSSH private key
  white_label:                       # Agency licences only
    name: Example Agency
    logo: brand/logo.png
```

Pro only; the scan doesn't write it. It makes `prodmask copy` write an evidence report after each copy: a JSON file and an HTML page, each with a signature made with your key. [docs/evidence.md](evidence.md) says how anyone checks one with `prodmask evidence verify` or `ssh-keygen`.

<!-- EVIDENCE-RELEASE: the sentence below is filled in when the Pro release is named -->
**Which Pro release reads `evidence:` is not yet named.** Pro releases before the evidence report refuse the section as an unknown key, so don't add it to a `prodmask.yml` that an older Pro still reads.

- **`dir`** is the folder reports are written to. It is made if it is missing.
- **`key_env`** names a variable that holds the signing key: the text of an OpenSSH private key file, or that text in base64 on one line, which suits CI secret stores that flatten line breaks. **`key_file`** is the path to the file instead. Give one of them. The key is an ed25519 key without a passphrase, and one made for reports only: it signs in the namespace `prodmask-evidence`, never as a login.
- **`white_label`**, for Agency licences only, puts your agency's `name` (plain text, at most 100 characters) and `logo` in place of prodmask's name and mark in the HTML page's header. The facts still say which prodmask Pro version made the copy, and the JSON records the name and the logo's SHA-256. The logo is a PNG or JPEG of at most 256 KB and 1,024 pixels each way, which Pro writes again as a PNG of at most 512 KB. Under a licence of another plan, or one the build doesn't know, the copy gives one warning and writes the standard report.

`dir`, `key_file` and `logo` are read as `keys.key_file` is: a path is read as it is written, so a relative one counts from the folder you run prodmask in, not from the folder `prodmask.yml` is in. As with `keys`, keep the private key out of the repository, in a folder only you can read; on Windows the file takes its folder's permissions.

`evidence` changes no rule, so changing it needs no new plan.

## Unique values

Generated values stay unique where the column has a unique index, and where an application keeps values unique without one, such as WordPress's logins, emails and nicenames. Values compare ignoring case and accents, as the common collations do. Where a collation equates more, such as `general_ci` with `ß` and `s`, a generated value could still meet a kept one: under an index the copy then stops with an error naming the column; without an index, such as the application-level uniques, it would pass unnoticed. Both are rare, since generated unique values end in random characters.

A unique column can't hold the same value in every row, so `null` in a NOT NULL one, and `empty` or `staging_password` in any, would make the copy fail on its second row. Where the column holds text or bytes, the starter config writes `hash` instead, with a comment that says why, as for Laravel's API tokens, Cashier's Stripe IDs, and Matomo's API tokens, which are in a column named `password`. The staging password doesn't log in there. Pro does the same for a `null` or an `empty` it chooses itself, and the lock says so. A `null`, `empty` or `staging_password` you write for such a column is your own: Pro won't copy with it, and `prodmask plan` names the column and the line, until you give it a rule that keeps the values apart, such as `hash`. With `mode: stable`, a value hashes the same way in every copy, so someone who holds the key could check a guess against it; `mode: per_run` avoids that.

A generated value can also have too few different values for a unique column, as a fake city has. There too the starter config writes `hash`, with a comment that says why. In a unique column of 3 characters or bytes or fewer, counted within its index's prefix, neither a hash nor most fakes can keep the values apart, so where the starter config's rule would be one of those, it writes the line commented out and leaves the rule to Pro. Uncommented, that line would stop `prodmask plan` at it, so leave it commented.

## What a copy keeps as it is

- **The schema's own text.** Tables, views and triggers are created as the source prints them, so literals in column defaults, comments, CHECK constraints, view definitions and partition values reach the copy as they are. Developers write those, not customers, but check them if yours hold data.
- **Settings' names**, as above.

## Coming in later versions

Pro refuses this section for now, with "not in this version yet":

- `subset`, to copy part of the data, following its relationships.
