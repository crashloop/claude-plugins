# Secret mask: adding a rule

Every byte of probe output passes `scripts/mask/mask.pl` on the target before it leaves. The
filter holds only two rules of its own: key blocks (PEM private keys, OpenVPN inline keys,
PuTTY `Private-Lines`) and, in `full` mode, the random-token rule (32 or more hex digits; 24
or more base64-like characters with a digit, a letter and entropy of at least 4.0 bits).
Everything else comes from two tables in `scripts/mask/`:

| Table | Columns (tab-separated) | Holds |
|---|---|---|
| `params.tsv` | `id kind regex sample expect` | credential parameters by command and file shape |
| `tokens.tsv` | `id regex sample expect` | token shapes converted from gitleaks |

`kind` is `flag`, `pos`, `env`, `header`, `url`, `config` or `blank`. A `blank` capture becomes
`REDACTED`; every other capture becomes `SECRET:` plus 12 hex digits of `sha256(salt + secret)`.

## Write the row

1. `regex` is Perl. Put the secret inside the named capture `s`. Use `(?:` for every other
   group: `mask.rules_text()` refuses a second capturing group. Duplicate `(?<s>` names in
   alternatives are fine; the filter masks the first that matched.
2. Macros: `{V}` is one shell word (bare, `'single'` or `"double"`, `s` inside the quotes);
   `{A}` is the rest of the logical line, continuation lines included; `{K}` is a word that
   makes a name a secret holder (`pass`, `pwd`, `secret`, `token`, `auth`, API key and more).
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
