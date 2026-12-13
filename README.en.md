# ArchiveGuard 🛡️

[![tests](https://github.com/nakame9/archive-guard/actions/workflows/tests.yml/badge.svg)](https://github.com/nakame9/archive-guard/actions/workflows/tests.yml)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![python: 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](pyproject.toml)

> 🇻🇳 Tiếng Việt: [README.md](README.md)

Command-line tool that scans **archives** (ZIP, RAR, 7z, TAR, GZ, BZ2, XZ, Office Open XML…) for signs of **trojan,
keylogger, worm, ransomware, stealer, backdoor/RAT, or downloader** activity – *before* you extract or open anything.

> ⚠️ ArchiveGuard **does not guarantee that a file is safe**. It tells you what was checked, what was detected, and whether
> the scan was complete and reliable. It supplements antivirus software and cannot replace it. See
> [When not to use it](#when-not-to-use-it) and the [threat model](docs/THREAT_MODEL.md) (documentation in Vietnamese).

## Key features

- **Without extracting anything to disk**, ArchiveGuard scans nested archives with a **shared resource budget** to defend against archive bombs.
- **Parsers run in sandboxed workers** with a hard timeout and CPU/RAM limits. On Linux, the sandbox uses Landlock +
  seccomp + network blocking. On macOS, sandbox-exec blocks writes and network access. The main process treats worker
  results as untrusted, merges ClamAV findings itself, and rejects malformed reports. A hardened Docker image is available.
- **Multiple detection layers** cover spoofed filenames, packers, behavior chains (tagged with MITRE ATT&CK IDs), Office
  macros, `.lnk` shortcuts, encoded PowerShell, anomalous ZIP structures, MalwareBazaar + URLhaus hashes, YARA (with
  signature-base rules), ClamAV, and VirusTotal (optional).
- **Never reports SẠCH (clean) when the scan is incomplete.** Password-protected, corrupt, oversized, or unsupported files
  and archives hidden behind other data are either extracted or reported as `CHƯA QUÉT ĐỦ` (incomplete scan), with reason
  codes in JSON. This invariant is tested by injecting faults into each parser and engine.
- **Operational features** include a configuration file, `--fail-on` for pipelines, `--allowlist`, Prometheus metrics, and signed hash updates.

## Installation

Requires Python 3.10+.

```bash
git clone --branch v0.19.0 https://github.com/nakame9/archive-guard.git && cd archive-guard
pip install --require-hashes -r requirements.txt && pip install --no-deps -e .   # use the exact versions tested
```

Installing `unrar` (to read RAR contents) and ClamAV (optional) is also recommended. See [Additional setup](docs/USAGE.md#cài-thêm).
For Docker, see [docs/USAGE.md#docker](docs/USAGE.md#docker).

## Quick start

```bash
archiveguard file.zip                       # scan one file
archiveguard Downloads/                     # scan every archive in the directory
archiveguard tailieu.rar -p 123456          # try a password
archiveguard file.zip --json baocao.json    # JSON report
archiveguard Downloads/ --require-sandbox   # refuse to scan if the system lacks a sandbox
```

```text
== hoa-don-thang-10.zip ==
  [NGUY HIỂM 100] hoa-don-thang-10.zip > HoaDon_T10.pdf.exe
      HIGH     Trojan / ngụy trang: Đuôi kép giả mạo: trông như .pdf nhưng thực ra là .exe [T1036.007]
      HIGH     Keylogger (ghi phím): Bắt phím VÀ gửi dữ liệu ra ngoài – chuỗi hành vi của keylogger [T1056.001]
               khớp: api.telegram.org/bot, getasynckeystate
      MEDIUM   Stealer (đánh cắp dữ liệu): Gửi dữ liệu ra ngoài qua Telegram bot / Discord webhook / SMTP [T1567] · khả năng
  [ĐÁNG NGỜ 30] hoa-don-thang-10.zip > autorun.inf
      MEDIUM   Worm (tự lây lan): autorun.inf – cơ chế tự chạy mà worm USB hay dùng [T1091]
  KẾT LUẬN: NGUY HIỂM – dấu hiệu: Keylogger (ghi phím), Stealer (đánh cắp dữ liệu), Trojan / ngụy trang, Worm (tự lây lan)
```

The tool's output is in Vietnamese. `[T…]` is a MITRE ATT&CK ID. `khả năng` (capability) indicates an API that legitimate software also uses. That API alone is insufficient to trigger a flag.

| Verdict | Exit code | Meaning |
|---|---|---|
| SẠCH | `0` | The **entire** contents were checked and no signs of danger were found |
| ĐÁNG NGỜ (suspicious) | `1` | Signs warrant a closer look |
| NGUY HIỂM (dangerous) | `2` | Strong indicators or a match for known malware |
| *(error)* | `3` | Unreadable file, worker crash… |
| CHƯA QUÉT ĐỦ | `4` | Some content could not be checked – **do not treat it as clean** |

## Measured accuracy

On two sets of clean software packages **never used to tune the rules** (70 and 75 packages), **2.0%** of common
software was flagged ĐÁNG NGỜ both times, and **10.5%** and **4.2%** of dual-use tools (debuggers, penetration testing
tools, keyboard hooks). **0%** were flagged NGUY HIỂM. **Recall on real
malware has yet to be measured.** The methodology, results for each round, and instructions for running your own benchmark
are in [docs/BENCHMARK.md](docs/BENCHMARK.md).

## When not to use it

| Situation | Why | What to do |
|---|---|---|
| Replacing antivirus/EDR | No real-time monitoring, no test runs of files, and no malware removal | Use it as a layer for **pre-extraction checks** alongside AV |
| Opening a file targeted specifically at you just because the verdict is SẠCH | Recall has yet to be measured. Heavily packed malware or malware that downloads a payload at runtime reveals very little | Open it in a virtual machine and use other tools as well |
| A network-isolated machine that cannot get updates | The hash list grows stale. Heuristics and YARA still run | Copy the signed hash file from the `hash-db` release, verify it on a machine with network access, and use `--hashes` |
| Very large files or unsupported formats (ISO, CAB, WIM, Zstandard…) | The verdict is CHƯA QUÉT ĐỦ | Raise the limits or extract the archive in a virtual machine and scan the contents |
| Untrusted data on Windows/ARM without Docker/WSL | ArchiveGuard has yet to support filesystem and network sandboxing on Windows or seccomp on ARM | Use Docker/WSL2 on Linux x86_64 with `--require-sandbox` |
| Sensitive documents with `--virustotal` | Sending the hash reveals that the file exists | Do not enable `--virustotal` for internal data |

## Documentation

| What you want | Read |
|---|---|
| All options, JSON, sandboxing, Docker, configuration, `--fail-on`, allowlists, metrics | [docs/USAGE.md](docs/USAGE.md) |
| Integrate with GitHub Actions, GitLab CI, or pre-commit | [docs/INTEGRATION.md](docs/INTEGRATION.md) |
| Troubleshoot errors, exit code 4, or an inactive sandbox | [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md) |
| Scoring, detection layers, and adding rules | [docs/RULES.md](docs/RULES.md) |
| Threat model covering what attackers control and what the sandbox can block | [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) |
| Supply chain and release verification | [docs/SECURITY-MODEL.md](docs/SECURITY-MODEL.md) |
| Understand the code, including modules, scan flow, and where to change X | [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) |
| Upcoming plans · change history | [docs/ROADMAP.md](docs/ROADMAP.md) · [CHANGELOG.md](CHANGELOG.md) |

## Contributing, bug reports, and security

- To report **false positives or missed detections** (the most valuable data for improving the rules), [open an issue](https://github.com/nakame9/archive-guard/issues/new/choose).
- To **contribute code or rules**, see [CONTRIBUTING.md](CONTRIBUTING.md).
- Report **security vulnerabilities** privately and do not open a public issue. Follow [SECURITY.md](SECURITY.md).

## License

The source code is licensed under [MIT](LICENSE). The included YARA rules, hash data, and sample files have their own licenses
or terms. See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). Use only for defensive and educational purposes.
