Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

go run . `
  -cn domain.net `
  -san domains.net,api.domain.net,goto.net `
  -c US `
  -day 180 `
  -ecdsa P-256 `
  -l California `
  -o DomikaNet `
  -ou "DomikaNet LLC." `
  -s california
