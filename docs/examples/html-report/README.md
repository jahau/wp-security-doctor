# HTML report example

[scan.html](scan.html) is the HTML report of a synthetic WordPress 6.6.2 test site (not a real site)
with planted problems. It has findings of every status: FAIL, WARN, UNKNOWN, SKIPPED and PASS.
GitHub shows the source of HTML files, so download the file and open it in a browser.

```bash
wp-security-doctor scan /path/to/wordpress --checks core,config,files --format html -o scan.html
```

An HTML comparison of two scans is in
[../snapshot-comparison/comparison.html](../snapshot-comparison/comparison.html).

The test suite regenerates both files and fails if they differ
(`UPDATE_EXAMPLES=1 pytest tests/test_html.py` updates them). The scan time is fixed in the examples.
