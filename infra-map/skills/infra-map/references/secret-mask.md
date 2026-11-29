# Secret mask: adding a rule

Every byte of probe output passes `scripts/mask/mask.pl` on the target before it leaves. The
filter holds only these rules of its own:

- key blocks: PEM private keys, OpenVPN inline keys, PuTTY `Private-Lines`;
- key material without its `BEGIN` line: two or more base64 lines of 64 to 76 characters,
  and everything held before an `-----END ... PRIVATE KEY-----` with no `BEGIN`;
- in `full` mode, the random-token rule: 32 or more hex digits, or 24 or more base64-like
  characters with a digit, a letter and entropy of at least 4.0 bits;
- the stdin rule's reader: it splits a logical line into pipelines, commands and groups, as
  a shell does. Which commands matter is table data (see "The stdin rule").

Everything else comes from two tables in `scripts/mask/`:

| Table | Columns (tab-separated) | Holds |
|---|---|---|
| `params.tsv` | `id kind regex sample expect` | credential parameters by command and file shape |
| `tokens.tsv` | `id regex sample expect` | token shapes converted from gitleaks |

`kind` is `flag`, `pos`, `env`, `header`, `url`, `config` or `blank`. A `blank` capture becomes
`REDACTED`; every other capture becomes `SECRET:` plus 12 hex digits of `sha256(salt + secret)`.

Three kinds hold state across lines, and a marker line resets them:

| Kind | Effect when its regex matches a line |
|---|---|
| `block` | A YAML block scalar opens: the following lines that are blank or more indented than this line become one `SECRET:` line. |
| `pair` | A name line holding a credential word: for the next 3 lines, `value` rows mask. |
| `value` | Masks only inside a `pair` window. |

Their `sample` is a line the row leaves unchanged and `expect` repeats it; their tests are
`test_yaml_block_scalars` and `test_name_value_pairs_across_lines`. Put them after the
masking rows.

## The stdin rule

A password fed to a command on stdin has no flag to anchor a regex on, so one rule covers
every shape. It reads each logical line as shell: pipelines split at `|`, commands at `;`,
`&&`, `||` and `&`, groups in `( )`, `{ }` and `if`/`while`/`for` up to their closing word,
and the command lines inside quotes, `$( )` and backquotes, three levels deep. Four kinds
of rows, last in `params.tsv`, tell it what the commands are:

| Kind | Its regex matches, from `\A` | Effect |
|---|---|---|
| `consumer` | a command that reads a password on stdin: the command word without quotes and folders, then the rest of the command | see below |
| `feeder` | a command word alone (`echo`, `printf`, `print`, `yes`) | its arguments reach stdin |
| `wrapper` | a command prefix with its options (`sudo -u root`, `env A=b`, `nice -n 5`, `then`) | the whole match is skipped to reach the command word |
| `carrier` | a command that runs another elsewhere (`ssh`, `sh -c`, `docker exec`) | a consumer may sit at any of its next 24 words, or inside a quoted one |

In a pipeline that holds a consumer:

- every argument word after a feeder word is masked, in each command before the consumer
  (the `printf` format too). The feeder word may follow a prefix, such as cron fields or
  `RUN`. Commands that are not feeders (`head`, `tr`, `tee`, `cat`) pass stdin on;
- every here-string (`<<< word`) up to the consumer is masked, and the feeders inside a
  process substitution `<( )` of those commands;
- the line's here-documents are read as secret: each body becomes one `SECRET:` line, in
  order, for every terminator form (`<<W`, `<<-W`, `<<'W'`, `<<"W"`, `<<\W`, `<<W"X"`). A
  body ends only at its terminator or at a marker line; a long one leaves as one `SECRET:`
  line per 200 lines. So a `<<` that is not a here-document, on a line that holds a
  consumer, hides the rest of that probe's output: it never leaks, but it costs detail.

A fully quoted word is masked inside its quotes. When the line holds a here-string or a
here-document, the first command's next 24 words are also tried as the command word, so a
prompt or cron fields before `sudo -S` do not hide it.

A row's `sample` is one line the row is needed for, and `expect` marks the masked word with
`§`: `test_every_stdin_row_masks_its_sample` checks that the sample is masked with the row
and untouched without it. To cover a new password reader, add a `consumer` row; to see
through a new prefix command, add a `wrapper` row (name its options that take an argument).

The second check backs this rule up on its own (`scan.py`, rule `stdin-feed`): a feeder
word anywhere in a command, even behind a prefix such as `path:` or a count, piped into a
command that reads a password on stdin, flags the line unless every fed word is `SECRET:` or
`REDACTED`. Its consumer list is written apart from this table. When you add a `consumer`
row, `test_stdin_consumers_stay_in_step_with_the_mask_table` fails until `scan.py` knows the
command too.

Known gaps, left on purpose:

- `mysql -u root -p X db`: with a space after `-p`, mysql prompts for the password and reads
  `X` as the database, so `X` is not masked.
- The `stdin-feed` check does not follow carriers (`ssh host passwd`), here-strings or
  here-documents; the mask does.
- A here-document that never meets its terminator (one ended with Ctrl-D, say) hides the
  rest of its section as `SECRET:` lines. It fails closed, and the probe still reads `ok`. In
  `base.histories` the state ends at the next `## file PATH` line, so it hides at most the
  rest of its own file; a reader should take a `SECRET:` line after a `<<` consumer as
  "rest hidden".

## Database logins: the sidecar scrubs first

Database probes log in with credentials found on the target (policy change of plan 3a; see
`collect.md` § "Probe file"). The sidecar `probes/svc/db.pl` never prints a secret it
found: before printing, it replaces every discovered secret in a client's or server's text
(raw, JSON-escaped, `mysql -B`-escaped, percent-encoded, and the base64 Basic token of
`user:secret`) with `SECRET:redacted`, and prints the count
under `## scrubbed`. A client's error text after a failed login is dropped. The built-in
RabbitMQ `guest` password is public and stays as is. This mask and `scan.py` remain the
second safeguard on the sidecar's output.

The widened sources (home `.my.cnf`, `config.php`, compose `environment:`, RabbitMQ
`conf.d`, and target.json `db_credentials`, which names paths only, in any format including
a Symfony `parameters.yml`) feed the same scrub and the same client rules; compose labels
reach the sidecar on stdin and are never printed. `test_db_sidecar.py` checks, per new
source and per engine of the `symfony` format, that its secret is in no output, no argv and
no child environment but psql's `PGPASSWORD`.

## Look-alike lines the config rows leave alone

The mask sees one line with no file name, so a row tells a secret file from probe output by
shape alone:

- `config-pgpass` (`host:port:database:user:password`) needs a fourth field that is not
  empty and does not start with `/`. The `base.accounts` line `name:uid:gid:home:shell` has
  a path or nothing there, so its shell stays.
- `config-line` with a bare `:` separator skips a lowercase word, a tab and a digit
  (`libkeyutils1:amd64<TAB>1.6.3-2...`): a dpkg row whose package name holds a `{K}` word.
  `key: value` with spaces or tabs inside the value still masks whole.
- `config-chap-secrets` (`client server secret ip`) needs a client that is not a lone `-`.
  The `db.pl` `## login` row `-<TAB>-<TAB><failed><TAB>-` (no credential used) has that
  shape, and its failed-login count would read as the secret.

Tests: `test_passwd_lines_and_dpkg_rows_are_not_credentials`,
`test_pgpass_lines_and_bare_colon_secrets_still_mask`,
`test_db_sidecar_login_rows_are_not_chap_secrets` and `test_chap_secrets_lines_still_mask`. Narrow a row only with a test that
its real secret form still masks.

## Write the row

1. `regex` is Perl. Put the secret inside the named capture `s`. Use `(?:` for every other
   group: `mask.rules_text()` refuses a second capturing group. Duplicate `(?<s>` names in
   alternatives are fine; the filter masks the first that matched.
2. Macros: `{V}` is one shell word (bare, `'single'` or `"double"`, `s` inside the quotes);
   `{A}` is the rest of the logical line, continuation lines included, up to the next
   occurrence of the command: the regex text from its first `\b` to its first `{A}`. That
   keeps a match inside one command and the scan linear; `{K}` is a word that
   makes a name a secret holder (`pass`, `pwd`, `pw`, `secret`, `token`, `key`, `credential`,
   `auth`, `salt`, `psk`); `{N}` is a pair label (a `name` or `key` field's value) holding
   a credential word as a whole word, split on `_ - . /` and case changes; `{P}`, placed
   before a value, exempts a path-like value (starts
   with `/`, `./` or `~/`, or ends in `.pem`, `.key`, `.crt` or `.pub`) and a public key
   line. Every rule must stay close to linear time on a 1 MB line
   (`test_every_row_is_linear_on_a_1_mb_line`): anchor at `^`, or start at a literal, and
   use atomic groups or possessive quantifiers for scans. Rules compile with `(?am)`:
   `^` and `$` anchor each physical line, also inside a
   joined continuation, and `\w` and `\s` are ASCII.
3. `sample` is one line the row must mask. `expect` is the same line with `§` where the mask
   stands, exactly once. Secrets are fake: `PLANTED_<n>`. In `tokens.tsv`, put one `~` inside
   a real token shape; the tests remove it, and no scanner reads the file as holding a token.
4. Rows run in file order and the first mask wins: a capture that overlaps an earlier
   `SECRET:` or `REDACTED` is left alone. Put a row that captures more (such as a rest-of-line
   value) before a row that captures one word.
5. Add one line using the new shape to `scripts/fixtures/secrets/planted.txt`.

## Check it

```
cd scripts && timeout 120 python3 -m pytest -q test_mask.py
```

The tests run each row alone and with both tables, check that `harmless.txt` (typical probe
output) is unchanged in `named` mode, that `planted.txt` leaves with no `PLANTED` string in
either mode, that masking is idempotent, and that a 1 MB line masks in under 3 s. A rule that
is slow on long lines (a lazy prefix with no fixed text after it) fails the last one.

## Refresh the token table

`scripts/mask/import_gitleaks.py PATH/gitleaks.toml` prints the rules of its `KEEP` list
without samples. Record the gitleaks tag and commit in the `tokens.tsv` header, write the
samples by hand, and keep `LICENSE-gitleaks` in step with the upstream notice.

## Sizes

The filter and the compiled rules travel in the environment and on the command line: each must
stay at or under 100,000 bytes (`test_tables_fit_the_size_limits`).
