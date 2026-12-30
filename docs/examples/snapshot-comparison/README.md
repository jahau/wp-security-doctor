# Snapshot comparison example

Two scans of the same synthetic WordPress 6.6.2 test site (not a real site), taken before and after
a round of changes:

- [base-report.json](base-report.json): debug output enabled, the file editor enabled,
  `FORCE_SSL_ADMIN` off and a stray PHP file in `uploads/`.
- [head-report.json](head-report.json): the configuration has been hardened, but a core file was
  edited, a different PHP file with an obfuscated `eval` appeared in `uploads/` and a backup
  `wp-config.php.bak` was left behind.

Both were written by `wp-security-doctor scan --checks core,config,files,plugins
--core-checksums checksums.json --format json`. The scan root was replaced with
`/var/www/example.com`.

```bash
wp-security-doctor compare base-report.json head-report.json                 # comparison.txt
wp-security-doctor compare base-report.json head-report.json --format json   # comparison.json
wp-security-doctor compare base-report.json head-report.json --format html   # comparison.html
```

The test suite regenerates [comparison.txt](comparison.txt) and [comparison.json](comparison.json)
and fails if they differ (`UPDATE_EXAMPLES=1 pytest tests/test_compare.py` updates them). The same applies to
[comparison.html](comparison.html), with `tests/test_html.py`.
