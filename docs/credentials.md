# What counts as a credential

- **A key in an `Authorization: Basic` credential:** the credential is decoded, and its user and password are read for the known key formats. A key sent as either, as Stripe's `curl -u sk_live_…:` sends it, is reported as that key with its live or test mode, whatever the other part holds. If a real password comes with it, that's reported as well.
- **A password with no key in it** is critical, unless it reads as an example: a placeholder word such as `password`, one character repeated, a value that starts with `$`, `%`, `{`, `[` or `<`, or the user's own name, as in `admin:admin`.
- **An empty or missing password:** the credential is critical only if its user reads as a random key: a part of 16 or more characters, with two kinds of character and 10 distinct ones, and no spaces, `@` or dots. `deploybot:` doesn't count.
- **A password in a URL** follows the same rule for examples, read after its percent-escapes, and doesn't count at a host reserved for examples. The host can be a name, a bracketed IPv6 address, a template such as `${DB_HOST}`, or empty, as in socket URLs. In a list of hosts, only the first is judged. A user or password can hold an `@`, written plainly or as `%40`, so each `@` before the path may be the one that ends the password, and it counts if any of those readings does: an address after the URL, such as `,ops@example.com`, doesn't make the URL an example. The scheme can have capitals or an underscore, and the user can be any length.
- **A password that holds a `/`, `?`, `#` or one `'`** counts too, as in `mysql://app:…/…@db/shop`, since some parsers take one. Those bytes end a URL for most, so such a password isn't read if the text before the first of them reads as a port, if the user reads as a host, with a dot and no `@`, or if the password holds a colon or a `%40`, or ends in one of them. In a web link or a repository's URL, such as `https://` or `git+ssh://`, only a `'` can be part of a password.
- **A Go driver's DSN** reads as a URL, with or without a scheme, as in `app:…@tcp(db:3306)/shop`. The password runs from the first colon to the `@` before `tcp(`, `tcp4(`, `tcp6(`, `unix(`, or a bracket that holds a port and closes before a `/`, and the host is the address in the brackets. Text can come before a DSN, so a label such as `dsn:`, or a port or a time, isn't read as its user or password.

What doesn't count stays out of the report, though it may be a working credential. The span finders in `pkg/detect` still find it, with the detail `placeholder`, for tools that clear credentials rather than count them. A Basic credential that doesn't decode to ASCII text is read only if it holds a key.

## A value the scan doesn't flag

The scan's finders cover the formats above. If your data holds a credential, or any other value you want treated as sensitive, that the scan doesn't flag, you can add a rule for it yourself in `prodmask.yml`:

- a mask for its column, key or JSON path, under [`tables`](config.md#tables);
- or one mask for every column, key or path that a pattern matches, under [`rules`](config.md#rules-keep-and-public).

prodmask Pro then masks it in every copy. The scan's own report still lists only what its finders recognise. If you think the scan should find a format, open an issue with a made-up example, never a real value.
