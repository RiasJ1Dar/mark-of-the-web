# mark-of-the-web

[Українською](README.md)

Read and write the Windows **Mark-of-the-Web**: the `Zone.Identifier`
alternate data stream (`ZoneId`, `ReferrerUrl`, `HostUrl`) that tells
SmartScreen, Office Protected View and the "file came from another computer"
warning that a file was downloaded.

- `mark_internet(path, host_url, referrer_url)`: mark a file like a browser
  does (`ZoneId=3`);
- `read` / `write` / `remove` ("Unblock") with a typed `ZoneIdentifier`;
- `ZoneIdentifier::parse` / `to_ini`: the stream format, tolerant on input
  (CRLF or LF, any case, BOM, UTF-16LE), browser-identical on output, unknown
  keys preserved on a round trip;
- no dependencies, no `unsafe`, no WinAPI: the stream is written as the file
  `<path>:Zone.Identifier`.

## Why

A download tool that does not set the mark is a SmartScreen bypass: what it
downloaded runs without a warning, and sooner or later antivirus vendors flag
the tool itself. Setting the mark takes a few lines, but getting the details
right does not: a missing file must not look "unmarked", a `HostUrl` with a
line break must not be able to inject `ZoneId=0`, a FAT32 drive must produce
an error the caller can log instead of a silent no-op.

### Platforms

The format code works on every OS (CI runs the tests on Linux and Windows). The file
functions exist on every target, so cross-platform code compiles without
`cfg`, but outside Windows they return `Error::Unsupported` (check with
`Error::is_unsupported()`). On Windows the file system must support alternate
data streams (NTFS, ReFS); FAT32/exFAT and many network shares give
`Error::Io`.

### Compared with alternatives

There are other ways to do this: the
[`windows`](https://crates.io/crates/windows) crate exposes the
`IZoneIdentifier` COM interface (with `IPersistFile` to save it), and writing
the stream by hand is a dozen lines. This crate is the small
dependency-free middle ground: no COM initialisation, a parser you can test on
any OS, and the edge cases above handled and tested.

## Install

```toml
[dependencies]
mark-of-the-web = "0.1"
```

## Example

```rust
use mark_of_the_web::{Zone, ZoneIdentifier, mark_internet, read};

let file = std::env::temp_dir().join("motw-readme-example.zip");
std::fs::write(&file, b"payload")?;

match mark_internet(&file, Some("https://cdn.example.com/file.zip"), Some("https://example.com/")) {
    Ok(()) => {
        let mark = read(&file)?.expect("just written");
        assert_eq!(mark.zone, Zone::Internet);
    }
    Err(e) if e.is_unsupported() => { /* not Windows: nothing to mark */ }
    // Do not fail the download, but do not stay silent either.
    Err(e) => eprintln!("warning: {e}"),
}

// The format alone works everywhere.
let parsed: ZoneIdentifier = "[ZoneTransfer]\r\nZoneId=3\r\n".parse()?;
assert!(parsed.zone.is_untrusted());

std::fs::remove_file(&file)?;
# Ok::<(), Box<dyn std::error::Error>>(())
```

MSRV: Rust 1.88.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in this crate by you, as defined in the Apache-2.0 license, shall
be dual licensed as above, without any additional terms or conditions.

---

Extracted from [Downloader](https://github.com/RiasJ1Dar/downloader).
