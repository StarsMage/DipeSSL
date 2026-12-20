<div align="center">

# DipeSSL

**CLI utility for ECDSA X.509 certificates, Root CA generation, and private keys**

[![Go](https://img.shields.io/badge/Go-1.18%2B-00ADD8?style=for-the-badge&logo=go&logoColor=white)](https://go.dev/dl/)
[![Release](https://img.shields.io/badge/version-v2.0.0-8A2BE2?style=for-the-badge)](https://github.com/StarsMage/DipeSSL/releases)
[![TLS/X.509](https://img.shields.io/badge/X.509-ECDSA-2EA44F?style=for-the-badge&logo=letsencrypt&logoColor=white)](#)
[![License](https://img.shields.io/badge/license-MIT-informational?style=for-the-badge)](LICENSE)

`01100100 01101001 01110000 01100101 01010011 01010011 01001100`

</div>

---

## Overview

**DipeSSL** is a lightweight Go CLI tool for generating self-signed X.509 certificates and Root CAs using Elliptic Curve Cryptography (ECDSA).

- **Curves:** Native support for `P-256`, `P-384`, and `P-521`
- **Zero deps:** Built strictly on the Go standard library
- **CA module:** Root CA generation split into `DipeRootCA.go`
- **Checksums & PEM:** Outputs PEM certificates/keys and optional `*.sha256` files

---

## Installation

### Prerequisites

- Go `1.18+`
- Git

### Build from source

```bash
git clone https://github.com/StarsMage/DipeSSL.git
cd DipeSSL

# Build the full package (DipeSSL.go + DipeRootCA.go)
go build -ldflags="-s -w" -o dipessl .
```

> **Note:** Do not run `go run DipeRootCA.go` directly. It is part of `package main` and has no `func main()`. Always use `go run .` or the built binary.

---

## Usage

### Minimal (defaults: 90 days, `P-256`, current directory)

```bash
go run . -cn domain.net
```

### Full self-signed certificate

Linux / macOS (bash):

```bash
go run . \
  -cn domain.net \
  -san "domains.net,api.domain.net,goto.net" \
  -day 180 \
  -ecdsa P-256 \
  -c US \
  -s California \
  -l California \
  -o DomikaNet \
  -ou "DomikaNet LLC." \
  -pc ./cert.crt \
  -pk ./key.key \
  -sha256
```

Windows (PowerShell):

```powershell
go run . `
  -cn domain.net `
  -san "domains.net,api.domain.net,goto.net" `
  -day 180 `
  -ecdsa P-256 `
  -c US `
  -s California `
  -l California `
  -o DomikaNet `
  -ou "DomikaNet LLC." `
  -pc ./cert.crt `
  -pk ./key.key `
  -sha256
```

### Root CA generation

```bash
go run . -cn "DipeSSL Root CA" -day 3650 -ecdsa P-256 -RootCA
```

---

## Flags

| Flag      | Description                                        | Default     | Required |
| --------- | -------------------------------------------------- | ----------- | -------- |
| `-cn`     | Common Name (CN)                                   | n/a         | **Yes**  |
| `-san`    | Comma-separated SAN DNS names                      | n/a         | No       |
| `-day`    | Certificate validity in days                       | `90`        | No       |
| `-ecdsa`  | ECDSA curve (`P-256`, `P-384`, `P-521`)            | `P-256`     | No       |
| `-RootCA` | Generate a self-signed Root CA via `DipeRootCA.go` | `false`     | No       |
| `-sha256` | Write `*.crt.sha256` and `*.key.sha256` checksums  | `false`     | No       |
| `-c`      | Country code (e.g. `US`, `DE`, `RU`)               | n/a         | No       |
| `-s`      | State / Province                                   | n/a         | No       |
| `-l`      | Locality / City                                    | n/a         | No       |
| `-o`      | Organization                                       | n/a         | No       |
| `-ou`     | Organizational Unit                                | n/a         | No       |
| `-pc`     | Output path for `.crt`                             | `./crt.crt` | No       |
| `-pk`     | Output path for `.key`                             | `./key.key` | No       |

---

## Project Layout

```text
.
├── DipeSSL.go          # CLI entry point, flag parsing, key/cert generation, PEM & SHA-256 export
├── DipeRootCA.go       # Root CA certificate builder & ASCII helper
├── go.mod
├── LICENSE
├── README.md
├── screen.png
└── tests/
    ├── server.go       # Local HTTPS test server
    ├── test.ps1        # Windows full self-signed test
    ├── test.sh         # Linux/macOS full self-signed test
    ├── test_cn.ps1     # Windows minimal (-cn only) test
    ├── test_cn.sh      # Linux/macOS minimal (-cn only) test
    ├── test_rootCa.ps1 # Windows Root CA test
    └── test_rootCa.sh  # Linux/macOS Root CA test
```

---

## Roadmap

- **v2.0.0 (current):** Modular `DipeRootCA.go`, optional DN/path flags, 90-day default, `-sha256`, `CN` SAN fix, `/tests` suite.
- **v3.0.0 (planned):** Load an existing Root CA cert and key to sign leaf certificates and build chains.

---

## Screenshot

![screenshot](screen.png)

---

## License

Distributed under the [MIT License](LICENSE). © 2026
