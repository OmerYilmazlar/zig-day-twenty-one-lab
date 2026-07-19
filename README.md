# Day Twenty One: Config Decoder Playground

A Zig-based decoding playground that tries common obfuscation transforms and ranks likely plaintext outputs.

## Features

- Extracts candidate ASCII tokens from binary/text input
- Attempts decode chains per token:
  - Base64 decode
  - ROT13
  - Single-byte XOR brute force
- Scores decoded outputs by readability and IOC-like cues
- Displays top-ranked candidate decodes

## Build

```bash
# Standard build
zig build-exe cfgdecode.zig -O ReleaseSmall

# Optimized Windows build
zig build-exe cfgdecode.zig -target x86_64-windows-gnu -O ReleaseSmall -fstrip -femit-bin="cfgdecode.exe"
```

## Usage

```bash
# Basic decode run
cfgdecode suspicious.bin

# Show more results
cfgdecode suspicious.bin --top 40

# Limit token count for speed
cfgdecode suspicious.bin --max-tokens 100
```

## Options

| Option | Description |
|--------|-------------|
| `--max-tokens N` | Max extracted tokens to decode (default: 150) |
| `--top N` | Number of best decoded outputs to show (default: 20) |
| `-h`, `--help` | Show help |

## Example Output

```text
=== Config Decoder Playground ===
File:       sample_encoded.txt
Size:       392 bytes
Tokens:     14
Candidates: 5

[1] score=98 method=base64
    src: aHR0cDovL2JhZC5leGFtcGxlL2FwaS92MS9jMg==
    out: http://bad.example/api/v1/c2

[2] score=87 method=xor-0x2a
    src: BRIXOYNFBOFY
    out: powershell -nop -w hidden
```

## Why It Matters

Malware configs are frequently obfuscated with lightweight encodings. This tool helps triage likely plaintext quickly before manual reversing.

## Related Tools

- Day Eleven: IOC Extractor (`iocx`)
- Day Twelve: Rule Engine (`zruler`)
- Day Twenty: Embedded PE Carver (`pecarve`)

## License

MIT License - See LICENSE file
