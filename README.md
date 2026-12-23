# FileGuard — Smart File Integrity & Duplicate Detection

**Project 014 | C17 | File-system utilities | Data structures & hashing**

FileGuard recursively scans a folder, fingerprints files, identifies exact duplicate content, and exports a CSV report. It is designed as a safe analysis tool: **it never deletes or modifies scanned files**.

## Features

- Recursive directory traversal.
- 64-bit FNV-1a content fingerprinting.
- File-size + hash candidate filtering.
- Byte-for-byte verification before a duplicate is reported (protects against hash collisions).
- CSV report with status, size, fingerprint, path, and original duplicate path.
- Summary statistics, including potential reclaimable bytes.
- Skips symbolic links/reparse points to avoid following directory loops.
- No third-party libraries.

## Important integrity note

FNV-1a is a fast non-cryptographic hash. It is useful here as a candidate filter, **not** as a security-grade checksum. FileGuard confirms duplicate candidates with a byte-for-byte comparison. Do not use its fingerprint as proof against malicious tampering.

## Requirements

- C compiler with C17 support.
- Windows: MinGW-w64 GCC or Visual Studio Developer Command Prompt.
- Linux/macOS: GCC or Clang (POSIX directory traversal is included).

## Build

### Windows — PowerShell + GCC

```powershell
gcc -std=c17 -O2 -Wall -Wextra -Wpedantic .\src\fileguard.c -o .\fileguard.exe
```

### Windows — MSVC

Run from a Developer Command Prompt:

```bat
cl /std:c17 /O2 /W4 src\fileguard.c /Fe:fileguard.exe
```

### Linux/macOS

```bash
cc -std=c17 -O2 -Wall -Wextra -Wpedantic src/fileguard.c -o fileguard
```

## Run

```powershell
.\fileguard.exe ".\sample_data" --csv ".\report.csv"
```

Summary only:

```powershell
.\fileguard.exe ".\sample_data" --quiet
```

Help:

```powershell
.\fileguard.exe --help
```

## Sample data

The `sample_data` directory contains:
- `alpha.txt` and `alpha-copy.txt` — exact duplicates.
- `different.txt` — different content.
- `nested/beta.txt` — another file in a nested directory.

Expected result: **4 files scanned, 1 duplicate copy** (assuming no files are changed).

## CSV columns

| Column | Meaning |
|---|---|
| `status` | `UNIQUE`, `DUPLICATE`, or `UNREADABLE` |
| `size_bytes` | File size in bytes |
| `fnv1a64` | 16-character hexadecimal FNV-1a fingerprint |
| `path` | Full scanned path |
| `duplicate_of` | Path of the first byte-identical file, otherwise blank |

## Test

After compiling, run:

```powershell
.\tests\run_tests.ps1
```

The test script checks the help output, sample scan counts, duplicate detection, CSV creation, and invalid-folder handling.

## Project structure

```text
Project_014_Smart_File_Integrity/
├── src/
│   └── fileguard.c
├── tests/
│   └── run_tests.ps1
├── sample_data/
│   ├── alpha.txt
│   ├── alpha-copy.txt
│   ├── different.txt
│   └── nested/
│       └── beta.txt
├── .gitignore
├── LICENSE
└── README.md
```

## Safety

FileGuard is read-only. It does not delete duplicates, rename files, or alter file contents. Review the report manually before taking any storage-cleanup action.
