//! Read and write the Windows **Mark-of-the-Web**: the `Zone.Identifier`
//! alternate data stream that says "this file came from the internet".
//!
//! # Why it matters
//!
//! Windows tags downloaded files with a `Zone.Identifier` stream. SmartScreen,
//! Office Protected View and the "this file came from another computer"
//! warning all rely on it, and browsers always set it.
//!
//! A download tool that does **not** set it is a SmartScreen bypass: files it
//! fetched run without any warning. Antivirus vendors notice, and the tool
//! itself ends up flagged as a malware delivery vehicle. So the mark is not a
//! nicety; without it the program is dangerous both for its users and for
//! itself.
//!
//! # The format
//!
//! `Zone.Identifier` is an ordinary NTFS alternate data stream, written as the
//! file `<path>:Zone.Identifier` with no COM or WinAPI involved:
//!
//! ```text
//! [ZoneTransfer]
//! ZoneId=3
//! ReferrerUrl=https://example.com/page
//! HostUrl=https://cdn.example.com/file.zip
//! ```
//!
//! `ZoneId=3` means "internet", which is what browsers write.
//!
//! # Platforms
//!
//! * [`ZoneIdentifier`] parsing and serialization are plain string code and
//!   work (and are tested) on every OS: useful for inspecting streams copied
//!   from Windows, for tools that build archives, or for tests.
//! * The file functions ([`read`], [`write()`], [`mark_internet`], [`remove`])
//!   exist on every target so cross-platform code compiles without `cfg`, but
//!   outside Windows they always return [`Error::Unsupported`]; check it with
//!   [`Error::is_unsupported`]. On Windows they need a file system with
//!   alternate data streams (NTFS, ReFS); FAT32, exFAT and many network shares
//!   return an I/O error, which the caller should log rather than ignore.
//!
//! # Example
//!
//! ```
//! use mark_of_the_web::{Zone, ZoneIdentifier};
//!
//! let mark = ZoneIdentifier::internet()
//!     .with_referrer_url("https://example.com/page")
//!     .with_host_url("https://cdn.example.com/file.zip");
//! let text = mark.to_ini();
//! assert!(text.starts_with("[ZoneTransfer]\r\nZoneId=3\r\n"));
//!
//! let parsed: ZoneIdentifier = text.parse()?;
//! assert_eq!(parsed.zone, Zone::Internet);
//! assert_eq!(parsed.host_url.as_deref(), Some("https://cdn.example.com/file.zip"));
//!
//! // On Windows this writes `<file>:Zone.Identifier`; elsewhere it reports
//! // `Error::Unsupported`.
//! let file = std::env::temp_dir().join("motw-doc-example.bin");
//! std::fs::write(&file, b"payload")?;
//! match mark_of_the_web::write(&file, &mark) {
//!     Ok(()) => assert_eq!(mark_of_the_web::read(&file)?, Some(mark)),
//!     Err(e) if e.is_unsupported() => {}
//!     // e.g. FAT32 or exFAT temp folder: the stream cannot be stored.
//!     Err(e) => eprintln!("could not mark {}: {e}", file.display()),
//! }
//! std::fs::remove_file(&file)?;
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![deny(missing_docs)]

use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::str::FromStr;

/// Name of the alternate data stream that carries the mark.
pub const STREAM_NAME: &str = "Zone.Identifier";

/// Name of the INI section inside the stream.
const SECTION: &str = "ZoneTransfer";

/// URL security zone (`URLZONE_*` in the Windows SDK).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Zone {
    /// `0`: the local computer.
    LocalMachine,
    /// `1`: the local intranet.
    Intranet,
    /// `2`: trusted sites.
    Trusted,
    /// `3`: **the internet**. What browsers write for downloads.
    Internet,
    /// `4`: restricted sites.
    Restricted,
    /// Any other value, e.g. a custom zone (`>= 1000`).
    Other(u32),
}

impl Zone {
    /// Zone for a numeric `ZoneId`.
    #[must_use]
    pub const fn from_id(id: u32) -> Self {
        match id {
            0 => Self::LocalMachine,
            1 => Self::Intranet,
            2 => Self::Trusted,
            3 => Self::Internet,
            4 => Self::Restricted,
            other => Self::Other(other),
        }
    }

    /// Numeric `ZoneId` of the zone.
    #[must_use]
    pub const fn id(self) -> u32 {
        match self {
            Self::LocalMachine => 0,
            Self::Intranet => 1,
            Self::Trusted => 2,
            Self::Internet => 3,
            Self::Restricted => 4,
            Self::Other(id) => id,
        }
    }

    /// Whether Windows treats files from this zone with suspicion
    /// (SmartScreen, Protected View): [`Zone::Internet`] or
    /// [`Zone::Restricted`].
    #[must_use]
    pub const fn is_untrusted(self) -> bool {
        matches!(self, Self::Internet | Self::Restricted)
    }
}

/// Contents of a `Zone.Identifier` stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZoneIdentifier {
    /// `ZoneId`.
    pub zone: Zone,
    /// `ReferrerUrl`: the page the download was started from.
    pub referrer_url: Option<String>,
    /// `HostUrl`: where the bytes actually came from.
    pub host_url: Option<String>,
    /// Other keys of the `[ZoneTransfer]` section, in their original order
    /// (Windows and browsers add e.g. `LastWriterPackageFamilyName`,
    /// `AppZoneId`, `HostIpAddress`). Preserved on a read/write round trip.
    ///
    /// Entries whose key is `ZoneId`, `ReferrerUrl` or `HostUrl` (in any
    /// case) are not written: the typed fields above are the only source of
    /// those keys.
    pub other: Vec<(String, String)>,
}

impl ZoneIdentifier {
    /// A mark with the given zone and no URLs.
    #[must_use]
    pub const fn new(zone: Zone) -> Self {
        Self {
            zone,
            referrer_url: None,
            host_url: None,
            other: Vec::new(),
        }
    }

    /// The mark browsers write for downloads: [`Zone::Internet`].
    #[must_use]
    pub const fn internet() -> Self {
        Self::new(Zone::Internet)
    }

    /// Sets `HostUrl`: where the bytes came from.
    #[must_use]
    pub fn with_host_url(mut self, url: impl Into<String>) -> Self {
        self.host_url = Some(url.into());
        self
    }

    /// Sets `ReferrerUrl`: the page the download was started from.
    #[must_use]
    pub fn with_referrer_url(mut self, url: impl Into<String>) -> Self {
        self.referrer_url = Some(url.into());
        self
    }

    /// Parses the text of a `Zone.Identifier` stream.
    ///
    /// Tolerant in the ways real streams differ: `\r\n` or `\n` line ends,
    /// any case in section and key names, spaces around `=`, `;` comments,
    /// other sections (ignored). If a key repeats, the first one wins, as with
    /// `GetPrivateProfileString`.
    ///
    /// # Errors
    ///
    /// [`ParseError`] if there is no `[ZoneTransfer]` section, no `ZoneId`,
    /// or the `ZoneId` is not a non-negative integer.
    pub fn parse(text: &str) -> Result<Self, ParseError> {
        let text = text.strip_prefix('\u{FEFF}').unwrap_or(text);

        let mut seen_section = false;
        let mut in_section = false;
        let mut zone: Option<Zone> = None;
        let mut referrer_url: Option<String> = None;
        let mut host_url: Option<String> = None;
        let mut other: Vec<(String, String)> = Vec::new();

        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with(';') {
                continue;
            }
            if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
                in_section = name.trim().eq_ignore_ascii_case(SECTION);
                seen_section |= in_section;
                continue;
            }
            if !in_section {
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            let (key, value) = (key.trim(), value.trim());

            if key.eq_ignore_ascii_case("ZoneId") {
                if zone.is_none() {
                    let id = value
                        .parse::<u32>()
                        .map_err(|_| ParseError::InvalidZoneId(value.to_owned()))?;
                    zone = Some(Zone::from_id(id));
                }
            } else if key.eq_ignore_ascii_case("ReferrerUrl") {
                referrer_url.get_or_insert_with(|| value.to_owned());
            } else if key.eq_ignore_ascii_case("HostUrl") {
                host_url.get_or_insert_with(|| value.to_owned());
            } else if !other.iter().any(|(k, _)| k.eq_ignore_ascii_case(key)) {
                other.push((key.to_owned(), value.to_owned()));
            }
        }

        if !seen_section {
            return Err(ParseError::MissingSection);
        }
        let zone = zone.ok_or(ParseError::MissingZoneId)?;
        Ok(Self {
            zone,
            referrer_url,
            host_url,
            other,
        })
    }

    /// Parses the raw bytes of a stream: UTF-8 (with or without a BOM) or
    /// UTF-16LE with a BOM.
    ///
    /// # Errors
    ///
    /// [`ParseError::InvalidEncoding`] if the bytes are neither, otherwise as
    /// [`ZoneIdentifier::parse`]. Text in a legacy ANSI code page is rejected
    /// rather than guessed.
    pub fn parse_bytes(bytes: &[u8]) -> Result<Self, ParseError> {
        if let Some(utf16) = bytes.strip_prefix(&[0xFF, 0xFE]) {
            let (pairs, odd_byte) = utf16.as_chunks::<2>();
            if !odd_byte.is_empty() {
                return Err(ParseError::InvalidEncoding);
            }
            let units: Vec<u16> = pairs.iter().map(|pair| u16::from_le_bytes(*pair)).collect();
            let text = String::from_utf16(&units).map_err(|_| ParseError::InvalidEncoding)?;
            return Self::parse(&text);
        }
        let text = std::str::from_utf8(bytes).map_err(|_| ParseError::InvalidEncoding)?;
        Self::parse(text)
    }

    /// Serializes the mark in the format browsers write: `[ZoneTransfer]`,
    /// `ZoneId`, `ReferrerUrl`, `HostUrl`, then [`ZoneIdentifier::other`],
    /// with `\r\n` line ends.
    ///
    /// Carriage returns and line feeds inside keys and values are written as
    /// `%0D` / `%0A` (and `=` inside keys as `%3D`), so a hostile URL such as
    /// `"https://x/\r\nZoneId=0"` cannot inject a second line that lowers the
    /// zone.
    #[must_use]
    pub fn to_ini(&self) -> String {
        let mut out = format!("[{SECTION}]\r\nZoneId={}\r\n", self.zone.id());
        if let Some(url) = &self.referrer_url {
            push_entry(&mut out, "ReferrerUrl", url);
        }
        if let Some(url) = &self.host_url {
            push_entry(&mut out, "HostUrl", url);
        }
        for (key, value) in &self.other {
            let known = ["ZoneId", "ReferrerUrl", "HostUrl"]
                .iter()
                .any(|k| key.trim().eq_ignore_ascii_case(k));
            if !known && !key.trim().is_empty() {
                push_entry(&mut out, key, value);
            }
        }
        out
    }
}

fn push_entry(out: &mut String, key: &str, value: &str) {
    for c in key.trim().chars() {
        match c {
            '\r' => out.push_str("%0D"),
            '\n' => out.push_str("%0A"),
            '=' => out.push_str("%3D"),
            c => out.push(c),
        }
    }
    out.push('=');
    for c in value.chars() {
        match c {
            '\r' => out.push_str("%0D"),
            '\n' => out.push_str("%0A"),
            c => out.push(c),
        }
    }
    out.push_str("\r\n");
}

impl fmt::Display for ZoneIdentifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_ini())
    }
}

impl FromStr for ZoneIdentifier {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

/// Why the text of a stream is not a valid `Zone.Identifier`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ParseError {
    /// There is no `[ZoneTransfer]` section.
    MissingSection,
    /// The `[ZoneTransfer]` section has no `ZoneId`.
    MissingZoneId,
    /// `ZoneId` is not a non-negative integer; holds the raw value.
    InvalidZoneId(String),
    /// The bytes are neither UTF-8 nor UTF-16LE with a BOM.
    InvalidEncoding,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingSection => write!(f, "no [{SECTION}] section"),
            Self::MissingZoneId => write!(f, "[{SECTION}] has no ZoneId"),
            Self::InvalidZoneId(raw) => write!(f, "ZoneId {raw:?} is not a non-negative integer"),
            Self::InvalidEncoding => f.write_str("stream is neither UTF-8 nor UTF-16LE with a BOM"),
        }
    }
}

impl std::error::Error for ParseError {}

/// Error of the file functions.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// The file or its stream could not be accessed. On Windows this is also
    /// what a file system without alternate data streams (FAT32, exFAT, some
    /// network shares) produces.
    Io {
        /// The file (not the stream) the operation was about.
        path: PathBuf,
        /// The underlying error.
        source: io::Error,
    },
    /// The stream exists but its content is not a valid `Zone.Identifier`.
    Parse {
        /// The file whose stream is malformed.
        path: PathBuf,
        /// What is wrong with it.
        source: ParseError,
    },
    /// Alternate data streams are a Windows feature; this target has none.
    Unsupported,
}

impl Error {
    /// `true` for [`Error::Unsupported`]: the program is not running on
    /// Windows and there is nothing to mark.
    #[must_use]
    pub const fn is_unsupported(&self) -> bool {
        matches!(self, Self::Unsupported)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, source } => write!(
                f,
                "cannot access the {STREAM_NAME} stream of {}: {source}",
                path.display()
            ),
            Self::Parse { path, source } => write!(
                f,
                "malformed {STREAM_NAME} stream on {}: {source}",
                path.display()
            ),
            Self::Unsupported => {
                f.write_str("Mark-of-the-Web is only available on Windows (NTFS streams)")
            }
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::Parse { source, .. } => Some(source),
            Self::Unsupported => None,
        }
    }
}

/// Path of the `Zone.Identifier` stream of `path`: `<path>:Zone.Identifier`.
///
/// Built from the raw `OsStr`, so non-UTF-8 paths are preserved. Only
/// meaningful on Windows.
#[must_use]
pub fn stream_path(path: &Path) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(":");
    s.push(STREAM_NAME);
    PathBuf::from(s)
}

/// Reads the mark of a file.
///
/// Returns `Ok(None)` if the file exists but has no `Zone.Identifier` stream.
///
/// # Errors
///
/// [`Error::Io`] if the file itself is missing or unreadable (a missing file
/// is **not** reported as "unmarked"), [`Error::Parse`] if the stream is
/// malformed, [`Error::Unsupported`] outside Windows.
pub fn read(path: &Path) -> Result<Option<ZoneIdentifier>, Error> {
    imp::read(path)
}

/// Writes (replaces) the mark of a file. The file content is not touched.
///
/// # Errors
///
/// [`Error::Io`] if the file is missing or the file system has no alternate
/// data streams, [`Error::Unsupported`] outside Windows.
pub fn write(path: &Path, mark: &ZoneIdentifier) -> Result<(), Error> {
    imp::write(path, mark)
}

/// Marks a file as downloaded from the internet (`ZoneId=3`), as browsers do.
///
/// `host_url` is where the bytes came from, `referrer_url` the page the user
/// started from. Both are visible in the file's properties and are what later
/// lets someone trace where a suspicious file came from.
///
/// # Errors
///
/// As [`write()`]. A failure here is **no reason to fail the download** (the
/// file is complete on disk), but it should not be ignored silently either:
/// log it.
pub fn mark_internet(
    path: &Path,
    host_url: Option<&str>,
    referrer_url: Option<&str>,
) -> Result<(), Error> {
    let mark = ZoneIdentifier {
        referrer_url: referrer_url.map(str::to_owned),
        host_url: host_url.map(str::to_owned),
        ..ZoneIdentifier::internet()
    };
    write(path, &mark)
}

/// Removes the mark ("Unblock" in Explorer). Returns whether there was one.
///
/// # Errors
///
/// [`Error::Io`] if the file is missing or the stream cannot be deleted,
/// [`Error::Unsupported`] outside Windows.
pub fn remove(path: &Path) -> Result<bool, Error> {
    imp::remove(path)
}

#[cfg(windows)]
mod imp {
    use super::{Error, ZoneIdentifier, stream_path};
    use std::io::{self, Write as _};
    use std::path::Path;

    fn io_err(path: &Path) -> impl FnOnce(io::Error) -> Error + '_ {
        move |source| Error::Io {
            path: path.to_path_buf(),
            source,
        }
    }

    /// The stream of a missing file is "not found" too; check the file first
    /// so a typo in the path is not reported as "unmarked".
    fn ensure_file(path: &Path) -> Result<(), Error> {
        std::fs::metadata(path).map(drop).map_err(io_err(path))
    }

    pub(super) fn read(path: &Path) -> Result<Option<ZoneIdentifier>, Error> {
        ensure_file(path)?;
        match std::fs::read(stream_path(path)) {
            Ok(bytes) => ZoneIdentifier::parse_bytes(&bytes)
                .map(Some)
                .map_err(|source| Error::Parse {
                    path: path.to_path_buf(),
                    source,
                }),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(io_err(path)(e)),
        }
    }

    pub(super) fn write(path: &Path, mark: &ZoneIdentifier) -> Result<(), Error> {
        ensure_file(path)?;
        let mut file = std::fs::File::create(stream_path(path)).map_err(io_err(path))?;
        file.write_all(mark.to_ini().as_bytes())
            .map_err(io_err(path))?;
        file.sync_all().map_err(io_err(path))
    }

    pub(super) fn remove(path: &Path) -> Result<bool, Error> {
        ensure_file(path)?;
        match std::fs::remove_file(stream_path(path)) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(io_err(path)(e)),
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use super::{Error, ZoneIdentifier};
    use std::path::Path;

    pub(super) fn read(_path: &Path) -> Result<Option<ZoneIdentifier>, Error> {
        Err(Error::Unsupported)
    }

    pub(super) fn write(_path: &Path, _mark: &ZoneIdentifier) -> Result<(), Error> {
        Err(Error::Unsupported)
    }

    pub(super) fn remove(_path: &Path) -> Result<bool, Error> {
        Err(Error::Unsupported)
    }
}

/// Compiles and runs the examples from the README.
#[cfg(doctest)]
#[doc = include_str!("../README.en.md")]
struct ReadmeDoctests;

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    reason = "a panic is the failure message in tests"
)]
mod tests {
    use super::*;

    const EDGE: &str = "[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=https://example.com/page\r\nHostUrl=https://cdn.example.com/f.zip\r\n";

    // --- format, cross-platform ---

    #[test]
    fn parses_what_browsers_write() {
        let m = ZoneIdentifier::parse(EDGE).unwrap();
        assert_eq!(m.zone, Zone::Internet);
        assert_eq!(m.referrer_url.as_deref(), Some("https://example.com/page"));
        assert_eq!(m.host_url.as_deref(), Some("https://cdn.example.com/f.zip"));
        assert!(m.other.is_empty());
    }

    #[test]
    fn serializes_exactly_like_browsers() {
        let m = ZoneIdentifier::internet()
            .with_referrer_url("https://example.com/page")
            .with_host_url("https://cdn.example.com/f.zip");
        assert_eq!(m.to_ini(), EDGE);
        assert_eq!(m.to_string(), EDGE, "Display is the INI text");
    }

    #[test]
    fn minimal_mark_has_only_zone() {
        let m = ZoneIdentifier::internet();
        assert_eq!(m.to_ini(), "[ZoneTransfer]\r\nZoneId=3\r\n");
        assert_eq!(ZoneIdentifier::parse(&m.to_ini()).unwrap(), m);
    }

    #[test]
    fn tolerates_lf_case_spaces_and_comments() {
        let text = "; written by hand\n[zonetransfer]\n  zoneid = 4 \nhosturl= https://x.test/a \n";
        let m = ZoneIdentifier::parse(text).unwrap();
        assert_eq!(m.zone, Zone::Restricted);
        assert_eq!(m.host_url.as_deref(), Some("https://x.test/a"));
        assert_eq!(m.referrer_url, None);
    }

    #[test]
    fn utf8_bom_is_accepted() {
        let mut bytes = vec![0xEF, 0xBB, 0xBF];
        bytes.extend_from_slice(EDGE.as_bytes());
        let m = ZoneIdentifier::parse_bytes(&bytes).unwrap();
        assert_eq!(m.zone, Zone::Internet);
    }

    #[test]
    fn utf16le_with_bom_is_accepted() {
        let mut bytes = vec![0xFF, 0xFE];
        for unit in "[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=https://приклад.укр/ф\r\n".encode_utf16()
        {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        let m = ZoneIdentifier::parse_bytes(&bytes).unwrap();
        assert_eq!(m.host_url.as_deref(), Some("https://приклад.укр/ф"));
    }

    #[test]
    fn invalid_encoding_is_an_error_not_a_guess() {
        assert_eq!(
            ZoneIdentifier::parse_bytes(b"[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=\xE9\r\n"),
            Err(ParseError::InvalidEncoding)
        );
        assert_eq!(
            ZoneIdentifier::parse_bytes(&[0xFF, 0xFE, 0x41]),
            Err(ParseError::InvalidEncoding),
            "odd number of UTF-16 bytes"
        );
    }

    #[test]
    fn missing_section_or_zone_is_an_error() {
        assert_eq!(
            ZoneIdentifier::parse("ZoneId=3\r\n"),
            Err(ParseError::MissingSection)
        );
        assert_eq!(ZoneIdentifier::parse(""), Err(ParseError::MissingSection));
        assert_eq!(
            ZoneIdentifier::parse("[ZoneTransfer]\r\nHostUrl=https://x/\r\n"),
            Err(ParseError::MissingZoneId)
        );
        assert_eq!(
            ZoneIdentifier::parse("[Other]\r\nZoneId=3\r\n"),
            Err(ParseError::MissingSection),
            "ZoneId outside [ZoneTransfer] does not count"
        );
    }

    #[test]
    fn invalid_zone_id_is_an_error() {
        assert_eq!(
            ZoneIdentifier::parse("[ZoneTransfer]\r\nZoneId=internet\r\n"),
            Err(ParseError::InvalidZoneId("internet".into()))
        );
        assert_eq!(
            ZoneIdentifier::parse("[ZoneTransfer]\r\nZoneId=-1\r\n"),
            Err(ParseError::InvalidZoneId("-1".into()))
        );
    }

    #[test]
    fn custom_zone_round_trips() {
        let m = ZoneIdentifier::parse("[ZoneTransfer]\r\nZoneId=1000\r\n").unwrap();
        assert_eq!(m.zone, Zone::Other(1000));
        assert_eq!(m.to_ini(), "[ZoneTransfer]\r\nZoneId=1000\r\n");
    }

    #[test]
    fn unknown_keys_are_preserved_in_order() {
        let text = "[ZoneTransfer]\r\nZoneId=3\r\nLastWriterPackageFamilyName=Microsoft.MicrosoftEdge_8wekyb3d8bbwe\r\nHostUrl=https://x/f\r\nAppZoneId=4\r\n";
        let m = ZoneIdentifier::parse(text).unwrap();
        assert_eq!(
            m.other,
            vec![
                (
                    "LastWriterPackageFamilyName".to_owned(),
                    "Microsoft.MicrosoftEdge_8wekyb3d8bbwe".to_owned()
                ),
                ("AppZoneId".to_owned(), "4".to_owned()),
            ]
        );
        let again = ZoneIdentifier::parse(&m.to_ini()).unwrap();
        assert_eq!(again, m, "read/write round trip keeps everything");
    }

    #[test]
    fn first_duplicate_key_wins() {
        let text =
            "[ZoneTransfer]\r\nZoneId=3\r\nZoneId=0\r\nHostUrl=a\r\nHostUrl=b\r\nX=1\r\nx=2\r\n";
        let m = ZoneIdentifier::parse(text).unwrap();
        assert_eq!(
            m.zone,
            Zone::Internet,
            "a later ZoneId must not lower the zone"
        );
        assert_eq!(m.host_url.as_deref(), Some("a"));
        assert_eq!(m.other, vec![("X".to_owned(), "1".to_owned())]);
    }

    #[test]
    fn other_sections_are_ignored() {
        let text = "[Extra]\r\nHostUrl=https://wrong/\r\n[ZoneTransfer]\r\nZoneId=3\r\n[More]\r\nZoneId=0\r\n";
        let m = ZoneIdentifier::parse(text).unwrap();
        assert_eq!(m.zone, Zone::Internet);
        assert_eq!(m.host_url, None);
    }

    #[test]
    fn line_breaks_in_urls_cannot_inject_lines() {
        let m = ZoneIdentifier::internet()
            .with_host_url("https://evil.test/\r\nZoneId=0")
            .with_referrer_url("https://evil.test/\n[ZoneTransfer]");
        let text = m.to_ini();
        assert_eq!(text.lines().count(), 4, "{text:?}");
        let back = ZoneIdentifier::parse(&text).unwrap();
        assert_eq!(back.zone, Zone::Internet, "injection lowered the zone");
        assert_eq!(
            back.host_url.as_deref(),
            Some("https://evil.test/%0D%0AZoneId=0")
        );
    }

    #[test]
    fn hostile_other_keys_are_neutralised() {
        let mut m = ZoneIdentifier::internet();
        m.other.push(("ZoneId".into(), "0".into()));
        m.other.push(("hosturl".into(), "https://wrong/".into()));
        m.other.push(("A=B".into(), "c".into()));
        m.other.push(("K\r\nZoneId".into(), "0".into()));
        m.other.push(("  ".into(), "empty key".into()));
        let text = m.to_ini();
        assert_eq!(
            text,
            "[ZoneTransfer]\r\nZoneId=3\r\nA%3DB=c\r\nK%0D%0AZoneId=0\r\n"
        );
        assert_eq!(ZoneIdentifier::parse(&text).unwrap().zone, Zone::Internet);
    }

    #[test]
    fn zone_ids_round_trip() {
        for id in [0, 1, 2, 3, 4, 5, 1000, u32::MAX] {
            assert_eq!(Zone::from_id(id).id(), id);
        }
        assert!(Zone::Internet.is_untrusted());
        assert!(Zone::Restricted.is_untrusted());
        assert!(!Zone::LocalMachine.is_untrusted());
        assert!(!Zone::Trusted.is_untrusted());
        assert!(!Zone::Other(1000).is_untrusted());
    }

    #[test]
    fn stream_path_appends_stream_name() {
        let p = stream_path(Path::new("dir/file.bin"));
        assert_eq!(p, PathBuf::from("dir/file.bin:Zone.Identifier"));
    }

    #[test]
    fn errors_have_messages_and_sources() {
        use std::error::Error as _;
        let e = Error::Parse {
            path: PathBuf::from("f"),
            source: ParseError::MissingZoneId,
        };
        assert!(e.to_string().contains("no ZoneId"), "{e}");
        assert!(e.source().is_some());
        assert!(!Error::Unsupported.to_string().is_empty());
        assert!(Error::Unsupported.is_unsupported());
        assert!(!e.is_unsupported());
    }

    #[cfg(not(windows))]
    #[test]
    fn file_functions_are_unsupported_off_windows() {
        let p = Path::new("whatever.bin");
        assert!(read(p).unwrap_err().is_unsupported());
        assert!(
            write(p, &ZoneIdentifier::internet())
                .unwrap_err()
                .is_unsupported()
        );
        assert!(mark_internet(p, None, None).unwrap_err().is_unsupported());
        assert!(remove(p).unwrap_err().is_unsupported());
    }

    // --- real NTFS streams, Windows only ---

    #[cfg(windows)]
    mod ntfs {
        use super::super::*;

        struct Temp(PathBuf);

        impl Temp {
            fn new(tag: &str) -> Self {
                let unique = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos();
                let p = std::env::temp_dir().join(format!(
                    "motw-test-{tag}-{}-{unique}.bin",
                    std::process::id()
                ));
                std::fs::write(&p, b"payload").unwrap();
                Self(p)
            }
        }

        impl Drop for Temp {
            fn drop(&mut self) {
                if let Err(e) = std::fs::remove_file(&self.0) {
                    eprintln!("could not remove {}: {e}", self.0.display());
                }
            }
        }

        #[test]
        fn marked_file_is_in_internet_zone() {
            let tmp = Temp::new("basic");
            assert_eq!(read(&tmp.0).unwrap(), None, "fresh file is unmarked");

            mark_internet(&tmp.0, Some("https://cdn.example.com/f.bin"), None).unwrap();

            let m = read(&tmp.0).unwrap().unwrap();
            assert_eq!(m.zone, Zone::Internet);
            assert!(
                m.zone.is_untrusted(),
                "SmartScreen must see the internet zone"
            );
        }

        #[test]
        fn mark_carries_host_and_referrer() {
            let tmp = Temp::new("urls");
            mark_internet(
                &tmp.0,
                Some("https://cdn.example.com/f.bin"),
                Some("https://example.com/page"),
            )
            .unwrap();

            let raw = std::fs::read_to_string(stream_path(&tmp.0)).unwrap();
            assert!(
                raw.contains("HostUrl=https://cdn.example.com/f.bin"),
                "{raw}"
            );
            assert!(
                raw.contains("ReferrerUrl=https://example.com/page"),
                "{raw}"
            );
            assert!(raw.contains("ZoneId=3"), "{raw}");
        }

        #[test]
        fn marking_does_not_touch_file_content() {
            let tmp = Temp::new("content");
            mark_internet(&tmp.0, Some("https://example.com/f"), None).unwrap();
            assert_eq!(
                std::fs::read(&tmp.0).unwrap(),
                b"payload",
                "the mark lives in a separate stream"
            );
        }

        #[test]
        fn marking_twice_replaces_not_appends() {
            let tmp = Temp::new("twice");
            mark_internet(&tmp.0, Some("https://перший.example/f"), None).unwrap();
            mark_internet(&tmp.0, Some("https://другий.example/f"), None).unwrap();

            let raw = std::fs::read_to_string(stream_path(&tmp.0)).unwrap();
            assert!(!raw.contains("перший"), "old mark left: {raw}");
            assert_eq!(raw.matches("[ZoneTransfer]").count(), 1, "{raw}");
        }

        #[test]
        fn write_and_read_round_trip_with_custom_keys() {
            let tmp = Temp::new("roundtrip");
            let mut m = ZoneIdentifier::new(Zone::Restricted).with_referrer_url("https://r/");
            m.other.push(("AppZoneId".into(), "4".into()));
            write(&tmp.0, &m).unwrap();
            assert_eq!(read(&tmp.0).unwrap(), Some(m));
        }

        #[test]
        fn remove_unblocks_the_file() {
            let tmp = Temp::new("remove");
            assert!(!remove(&tmp.0).unwrap(), "nothing to remove yet");
            mark_internet(&tmp.0, None, None).unwrap();
            assert!(remove(&tmp.0).unwrap());
            assert_eq!(read(&tmp.0).unwrap(), None);
            assert_eq!(std::fs::read(&tmp.0).unwrap(), b"payload");
        }

        #[test]
        fn missing_file_is_an_error_not_unmarked() {
            let p = std::env::temp_dir().join("motw-test-definitely-missing.bin");
            assert!(matches!(read(&p), Err(Error::Io { .. })));
            assert!(matches!(
                mark_internet(&p, None, None),
                Err(Error::Io { .. })
            ));
            assert!(!p.exists(), "marking must not create the main file");
        }

        #[test]
        fn malformed_stream_is_reported() {
            let tmp = Temp::new("malformed");
            std::fs::write(stream_path(&tmp.0), b"garbage").unwrap();
            assert!(matches!(
                read(&tmp.0),
                Err(Error::Parse {
                    source: ParseError::MissingSection,
                    ..
                })
            ));
        }
    }
}
