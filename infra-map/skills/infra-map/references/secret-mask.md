# Secret mask: adding a rule

Every byte of probe output passes `scripts/mask/mask.pl` on the target before it leaves. The
filter holds only these rules of its own:

- key blocks: PEM private keys, OpenVPN inline keys, PuTTY `Private-Lines`;
- key material without its `BEGIN` line: two or more base64 lines of 64 to 76 characters,
  and everything held before an `-----END ... PRIVATE KEY-----` with no `BEGIN`;
- in `full` mode, the random-token rule: 32 or more hex digits, or 24 or more base64-like
  characters with a digit, a letter and entropy of at least 4.0 bits.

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
| `heredoc` | Its match opens the here-documents of the line, from the one at capture `s` on, when a password reader (`sudo -S`, `passwd`, `mysql` and others) is the command. Every POSIX terminator form works (`<<W`, `<<-W`, `<<'W'`, `<<"W"`, `<<\W`, `<<W"X"`); bodies follow in order, each becomes one `SECRET:` line, and the state stops after 200 lines. |

Their `sample` is a line the row leaves unchanged and `expect` repeats it; their tests are
`test_yaml_block_scalars` and `test_name_value_pairs_across_lines`. Put them last in the
table.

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
