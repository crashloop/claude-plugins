r"""Convert the kept rules of a downloaded `gitleaks.toml` to `tokens.tsv` rows.

A one-off converter kept for the next refresh. It prints `id<TAB>regex<TAB><TAB>` rows; the
samples and expectations are then written by hand. Usage:

    python3 -I import_gitleaks.py PATH/TO/gitleaks.toml > rows.tsv

The secret group becomes the named capture `s`: the rule's `secretGroup`, else every group
(the filter masks the first that matched, as gitleaks does), else the whole match. Two more
edits: a leading `(?i)[\w.-]{0,50}?` name prefix is dropped (it never changes `s`), and the
`ALLOW` lookaheads stand in for rule allowlists.
"""
import sys
import tomllib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import mask  # noqa: E402  (after the path fix: python3 -I drops the script folder)

# Rule ids to keep; 'whole' masks the full match instead of the rule's groups.
KEEP = {
    'aws-access-token': None, 'alibaba-access-key-id': None, 'gcp-api-key': None,
    'azure-ad-client-secret': None, 'digitalocean-pat': None,
    'digitalocean-access-token': None, 'heroku-api-key-v2': None,
    'cloudflare-origin-ca-key': None, 'github-pat': None, 'github-fine-grained-pat': None,
    'github-oauth': None, 'github-app-token': None, 'github-refresh-token': None,
    'gitlab-pat': None, 'gitlab-ptt': None, 'gitlab-deploy-token': None,
    'gitlab-runner-authentication-token': None, 'slack-bot-token': None,
    'slack-user-token': None, 'slack-app-token': None, 'slack-webhook-url': None,
    'microsoft-teams-webhook': 'whole', 'discord-api-token': None,
    'telegram-bot-api-token': None, 'stripe-access-token': None,
    'square-access-token': None, 'shopify-access-token': None, 'sendgrid-api-token': None,
    'mailgun-private-api-token': None, 'mailchimp-api-key': None, 'twilio-api-key': None,
    'sendinblue-api-token': None, 'npm-access-token': None, 'pypi-upload-token': None,
    'rubygems-api-token': None, 'openai-api-key': None, 'anthropic-api-key': None,
    'anthropic-admin-api-key': None, 'huggingface-access-token': None,
    'perplexity-api-key': None, 'jwt': None, 'age-secret-key': None,
    'hashicorp-tf-api-token': None, 'vault-service-token': None,
    'doppler-api-token': None, 'grafana-service-account-token': None,
    'sentry-user-token': None, 'databricks-api-token': None, 'linear-api-key': None,
    'postman-api-token': None, 'pulumi-api-token': None,
    '1password-service-account-token': None, 'generic-api-key': None,
}
# Rule allowlists kept as a lookahead before the secret: gitleaks skips letters-only values;
# public key lines are not secrets either.
ALLOW = {'generic-api-key': r'''(?![a-zA-Z_.-]+(?:[\x60'"\s;]|\\[nr]|$))'''
                           r'''(?!(?:ssh-(?:rsa|dss|ed25519)|ecdsa-sha2-\S+)\s+(?:AAAA|SECRET:))'''}
# A lazy name prefix that only widens the match; in Perl it costs seconds per long line.
NAME_PREFIX = r'(?i)[\w.-]{0,50}?'
# JSON pair labels: a quoted `key` or `name` field names the secret, it does not hold one.
LABELS = {'generic-api-key': r'''(?!(?:key|name)["']\s*:)'''}


def convert(regex, secret_group=0, policy=None):
    """Rewrite a gitleaks regex so the secret is the named capture `s`.

    Args:
        regex: The gitleaks (Go RE2) regex; the kept rules use syntax Perl shares.
        secret_group: The rule's `secretGroup`; 0 when unset.
        policy: 'whole' to capture the full match.

    Returns:
        The regex with capture `s` and every other group non-capturing.
    """
    groups = [pos for pos, _ in mask.capture_groups(regex)]
    if policy == 'whole' or not groups:
        chosen = set()
    elif secret_group:
        chosen = {groups[secret_group - 1]}
    else:
        chosen = set(groups)
    out, last = [], 0
    for pos in groups:
        out.append(regex[last:pos] + ('(?<s>' if pos in chosen else '(?:'))
        last = pos + 1
    body = ''.join(out) + regex[last:]
    return body if chosen else f'(?<s>{body})'


def main(argv):
    """Print the kept rules of the gitleaks config at `argv[1]`, in `KEEP` order."""
    with open(argv[1], 'rb') as fh:
        rules = {r['id']: r for r in tomllib.load(fh)['rules']}
    missing = [rid for rid in KEEP if rid not in rules]
    if missing:
        sys.exit(f'not in the config: {", ".join(missing)}')
    for rid, policy in KEEP.items():
        rule = rules[rid]
        regex = convert(rule['regex'], rule.get('secretGroup', 0), policy)
        if regex.startswith(NAME_PREFIX):
            regex = '(?i)' + LABELS.get(rid, '') + regex[len(NAME_PREFIX):]
        if rid in ALLOW:
            regex = regex.replace('(?<s>', ALLOW[rid] + '(?<s>', 1)
        print(f'{rid}\t{regex}\t\t')


if __name__ == '__main__':
    main(sys.argv)
