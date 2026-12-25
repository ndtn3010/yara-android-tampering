# yara-android-tampering

YARA rules for detecting Android native tampering frameworks, cheat-loader
families, and common runtime-injection techniques observed in Android game
and app threat intelligence work.

Published as defensive signatures — all rules target **loaders / tampering
components**, not the games or apps they target. Rules are intended for:

- platform-integrity teams at mobile game publishers
- mobile anti-fraud detection pipelines
- on-device Android threat-hunting tooling
- shared-sample triage (MalwareBazaar, VirusTotal)

Companion writeups (with IOCs, call-graphs, and disclosure timelines) are
published at <https://ndtn3010-site.pages.dev/writeups>.

## Scope

Currently covers:

| Family / technique                       | File                              |
|------------------------------------------|-----------------------------------|
| Reseller cheat-loader (3-stage init)     | `rules/android_reseller_loader.yar` |
| Generic il2cpp mid-function hook sites   | `rules/android_il2cpp_hooks.yar`  |
| Native anti-debug constants (common)     | `rules/android_antidebug_native.yar` |
| Zygisk / Riru module shape               | `rules/android_zygote_module.yar` |

## Usage

```sh
yara -r rules/ path/to/libclient.so
yara -r rules/ path/to/app.apk           # scans embedded ELFs
yara -s -r rules/ ./sample-corpus/       # verbose, with match strings
```

For triage pipelines, pair with `androguard` for APK unpacking and
`apktool` for resource inspection. For VirusTotal retrohunts, each rule's
`meta` block includes a stable `author` + `date` tag so false positives
can be tracked back to a specific signature revision.

## Disclosure policy

Rules are published after the detected family has been reported to the
affected publisher / anti-cheat vendor, and after the on-device signal
described in the companion writeup has been confirmed detectable at the
platform. Contact: `nn30102008@gmail.com` (PGP on the website).

## License

MIT, see `LICENSE`. Credit appreciated but not required.
