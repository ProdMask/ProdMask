# Checking an evidence report

prodmask Pro can write an evidence report after a copy: a JSON file and an HTML page that record what it did to one copy of a database, and what it checked. Each is signed with a key its owner holds. This page is for whoever receives a report, such as an auditor, a customer or a colleague, and wants to know that the file is the one that was signed.

A passing check shows that the holder of the key signed these exact bytes. It doesn't show that prodmask computed what the report says: whoever holds the key could have written the report by hand and signed it. Weigh a report by who holds the key.

## With prodmask

```bash
prodmask evidence verify --key customer.pub prodmask-evidence-20261201-100000-abcdefghij23.json
```

`prodmask evidence verify` is in the free build of prodmask. It needs no database, no licence and no network, and it takes the file as an argument in any shell, PowerShell and cmd included.

```
prodmask evidence verify --key KEY [--sig FILE] [--dump FILE] REPORT
```

- **`KEY`** is the `.pub` file of the key the report was signed with, or that key's line (`ssh-ed25519 AAAA…`). Ask its holder for it, and get it from them, not from the report: the key is never read from inside the signature, which is only compared with the one you give. A report signed by any other key fails.
- **`REPORT`** is the `.json` or the `.html` file. Its signature is `REPORT.sig`, beside it, unless `--sig` names another file.
- **`--dump FILE`** also compares a dump with the report: its SHA-256 and size must equal the ones the report holds. It needs the `.json`, and a report whose output is a dump that was kept. A copy that failed verification stopped before its dump got its name, so the dump wasn't kept, and `--dump` on that copy's report fails: there is no dump to compare.

The command checks, in this order:

1. the signature reads, and its key is the one given;
2. the signature holds over the file's bytes;
3. for a `.json`, the file reads as `prodmask-evidence/1`;
4. with `--dump`, the dump is the one the report names.

For a `.json` that passes, it prints four lines, and nothing else from the report:

```
Verified: evidence report abcdefghij23, signed by the holder of key SHA256:4as21GoajYJDYHEhscpFLXj2+LaskHtKbFqESNRFZwo.
Made by prodmask Pro 1.0.0 on 2026-12-01 10:00:00 UTC, licensed to Example Ltd.
Outcome: The copy passed verification and is in place.
Output: the database shop_staging.
```

For a dump, the last line reads `Output: the dump shop_staging.sql, whose SHA-256 matches.` once `--dump` has checked it, and without `--dump` it names the dump and claims nothing about the file. A failed copy's report names its dump by its base name alone, and the line reads `Output: the dump shop_staging.sql, not kept.`; for a copy into a database, it reads `Output: the database shop_staging, not put in place.` For an `.html`, it prints the first line only. Control characters in the fields it prints are replaced with `?`.

| Status | Meaning |
|---|---|
| 0 | Every step passed: the key's holder signed this report, and it hasn't changed since. It doesn't say the copy passed; the `Outcome` line says how the copy ended. |
| 1 | A step failed, and the message says which: the signature is from another key, the file changed after it was signed, the format is newer ("update prodmask"), the dump differs or the report has none to compare, or REPORT, the signature file or the dump can't be read. |
| 2 | The command was used wrongly: no `--key`, no `REPORT`, a `REPORT` that isn't a `.json` or `.html`, a `--key` that can't be read or isn't an ssh-ed25519 public key, or `--dump` with an `.html`. |

## With ssh-keygen

If you'd rather not trust our binary, `ssh-keygen` checks the same signature. A report is signed as `ssh-keygen -Y sign -n prodmask-evidence` signs a file, so OpenSSH reads it as it is. These commands need a shell with `<`: on Windows, run them through `cmd /c` or in Git Bash, since PowerShell has no `<`.

### With an allowed_signers file

Write a file, here `allowed_signers`, with one line: a name for the key's holder, the namespace, and the public key.

```
reports@example.com namespaces="prodmask-evidence" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA…
```

Then:

```bash
ssh-keygen -Y verify -f allowed_signers -I reports@example.com -n prodmask-evidence \
  -s prodmask-evidence-20261201-100000-abcdefghij23.json.sig \
  < prodmask-evidence-20261201-100000-abcdefghij23.json
```

On success it prints `Good "prodmask-evidence" signature for reports@example.com with ED25519 key SHA256:…` and exits 0. A signature from another key, or for another namespace, fails. `-I` is the name on the line, and `namespaces=` keeps the key from vouching for anything but a report.

The oldest release with `-Y verify` is **OpenSSH 8.1**: its release notes add ssh-keygen's signing and verification, and its ssh-keygen manual is the first to list `-Y verify` and `-Y check-novalidate`. Run `ssh -V` to see yours.

### Without a file of keys

```bash
ssh-keygen -Y check-novalidate -n prodmask-evidence \
  -s prodmask-evidence-20261201-100000-abcdefghij23.json.sig \
  < prodmask-evidence-20261201-100000-abcdefghij23.json
```

`check-novalidate` checks that the signature holds over the file, but it takes the key from inside the signature, so anyone's signature passes. **Compare the fingerprint it prints with the key holder's, every time.** It prints a line such as `Good "prodmask-evidence" signature with ED25519 key SHA256:4as21GoajYJDYHEhscpFLXj2+LaskHtKbFqESNRFZwo`; the holder's own fingerprint is what `ssh-keygen -l -f customer.pub` prints. If they differ, the report isn't signed by their key, whatever else the command says.

`check-novalidate` came with the same release, **OpenSSH 8.1**. Older Windows 10 builds ship an older OpenSSH: there, use `prodmask evidence verify`.

`ssh-keygen` checks the signature and nothing else. It doesn't read the JSON, compare a dump or refuse a newer format.

## Keep reports as written

A signature covers the file's bytes. A report stored with its line endings changed no longer verifies, and `prodmask evidence verify` says the file changed after it was signed. Git does this with `autocrlf`, as do some editors and file transfers. Copy reports as binary, and in a folder of reports kept in git, add a `.gitattributes` with:

```
*.json -text
*.html -text
```

(or the folder's path in front of each pattern). The `.sig` files' line endings don't matter.

## The signature's format

A signature is an SSH signature in the format of OpenSSH's `PROTOCOL.sshsig`, which `ssh-keygen -Y sign` writes: the armour `-----BEGIN SSH SIGNATURE-----` … `-----END SSH SIGNATURE-----` around the base64 of this blob.

- `SSHSIG`, then version 1;
- the public key, as an `ssh-ed25519` key;
- the namespace `prodmask-evidence`;
- an empty reserved string;
- the hash name, `sha512` (`sha256` is also accepted);
- the signature: the string `ssh-ed25519` and 64 bytes.

What is signed is Ed25519 over `SSHSIG`, the namespace, the reserved string, the hash name and the file's hash, each as an SSH string. The checker refuses any other namespace, key type or hash, a version other than 1, a reserved string that isn't empty, and bytes after the end of any part. A key's fingerprint is `SHA256:` and the unpadded base64 of the SHA-256 of its blob, as `ssh-keygen -l` prints it. The checker is `pkg/evidence` in this repository and uses Go's standard library alone.

## The envelope's fields

The first field a reader looks at is `format`, `prodmask-evidence/1`. A newer layout gets a new number, and an older prodmask says "made by a newer prodmask: update prodmask". The command reads these fields, and a report holds more:

| Field | What it is |
|---|---|
| `format` | `prodmask-evidence/1`. |
| `run_id` | The run's id, twelve characters. |
| `made` | When the copy finished, in UTC. |
| `tool.version_line` | The build that made it, as `prodmask version` prints it. |
| `licence.licensee` | Who the licence is for. No licence id is written. |
| `outcome.kind`, `outcome.sentence` | How the copy ended: `in_place`, `in_place_unfinished` or `failed_verification`, and a fixed sentence that says so. |
| `output.kind` | `database`, with `output.database`, or `dump`, with `output.file` (the base name), `output.sha256` and `output.bytes`. In a `failed_verification` report the dump wasn't kept: `output.sha256` is empty and `output.bytes` is 0, and a report that gives either is refused. |

An `.html` report holds one line, `<meta name="prodmask-evidence" content="prodmask-evidence/1 run:<run id>">`, which is where the command reads its run id. The `.html` and the `.json` are signed on their own, and each says nothing about the other.
