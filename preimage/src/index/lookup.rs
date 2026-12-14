use std::fs::File;
use std::io::{BufRead, BufReader, Seek, SeekFrom};
use std::ops::Range;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use memmap2::Mmap;

use super::entry::{decode_position, ENTRY_SIZE, HASH_PREFIX_LEN, POSITION_LEN};
use crate::HashAlgorithm;

/// A match from looking up one hash against one index.
///
/// `recomputed_hash` is always the word's whole digest, so a caller can show what the
/// word really hashes to alongside how much of it the query confirmed.
pub enum LookupMatch {
    /// The query is the word's whole digest.
    Full {
        /// The raw plaintext bytes from the wordlist.
        plaintext: Vec<u8>,
        recomputed_hash: Vec<u8>,
        algorithm: &'static dyn HashAlgorithm,
    },
    /// The query is not the word's whole digest, but is either a prefix of it (a
    /// truncated hash) or a near miss: it agrees with the first eight bytes, which are
    /// what the index stores, and differs after them. Near misses are how an LM hash is
    /// half-cracked when only its first half is in the dictionary.
    Partial {
        /// The raw plaintext bytes from the wordlist.
        plaintext: Vec<u8>,
        recomputed_hash: Vec<u8>,
        algorithm: &'static dyn HashAlgorithm,
    },
}

impl LookupMatch {
    /// Get the plaintext bytes regardless of match type.
    pub fn plaintext(&self) -> &[u8] {
        match self {
            LookupMatch::Full { plaintext, .. } => plaintext,
            LookupMatch::Partial { plaintext, .. } => plaintext,
        }
    }

    /// Get the plaintext as a lossy UTF-8 string (for display).
    pub fn plaintext_lossy(&self) -> std::borrow::Cow<'_, str> {
        String::from_utf8_lossy(self.plaintext())
    }

    /// Get the recomputed full hash bytes.
    pub fn recomputed_hash(&self) -> &[u8] {
        match self {
            LookupMatch::Full {
                recomputed_hash, ..
            } => recomputed_hash,
            LookupMatch::Partial {
                recomputed_hash, ..
            } => recomputed_hash,
        }
    }

    /// Get the algorithm that produced this match.
    pub fn algorithm(&self) -> &'static dyn HashAlgorithm {
        match self {
            LookupMatch::Full { algorithm, .. } => *algorithm,
            LookupMatch::Partial { algorithm, .. } => *algorithm,
        }
    }

    /// Returns true if this is a full match.
    pub fn is_full(&self) -> bool {
        matches!(self, LookupMatch::Full { .. })
    }
}

impl super::IndexFile {
    /// Open the index for hash lookups, consuming the `IndexFile`.
    ///
    /// The index must be sorted. The dictionary is the wordlist used to
    /// create the index.
    pub fn into_lookup_table(
        self,
        algorithm: &'static dyn HashAlgorithm,
        dict_path: &Path,
    ) -> Result<LookupTable> {
        LookupTable::open(algorithm, &self.path, dict_path)
    }
}

/// An mmap-backed sorted index for hash lookups.
pub struct LookupTable {
    algorithm: &'static dyn HashAlgorithm,
    index_mmap: Mmap,
    dict_path: PathBuf,
    entry_count: u64,
}

/// The result of a collision-block walk: what was kept, and what was there.
///
/// `matches.len()` is what the caller got; `total_matches` is what the block held. They
/// differ only when a limit was applied and the block was larger than it, which is the
/// signal a caller needs to say so rather than silently presenting a subset as the whole
/// answer.
#[derive(Default)]
pub struct LookupOutcome {
    /// Matches retained, at most the requested limit. Full matches come first.
    pub matches: Vec<LookupMatch>,
    /// How many matches the block held in total, whether or not they were retained.
    pub total_matches: usize,
}

impl LookupOutcome {
    /// How many matches were dropped to satisfy the limit.
    pub fn dropped(&self) -> usize {
        self.total_matches.saturating_sub(self.matches.len())
    }

    /// Whether the limit actually bit.
    pub fn is_truncated(&self) -> bool {
        self.dropped() > 0
    }
}

impl LookupTable {
    /// Open a lookup table.
    ///
    /// The index file must be sorted. The dictionary file is the original
    /// wordlist used to create the index.
    /// Open an index and bind it to the dictionary it was built from.
    ///
    /// # Trust
    ///
    /// **Both files must be trusted, and must not change while this table is open.**
    /// `preimage` is a tool for searching data you built and own; it does not defend
    /// against a hostile index or wordlist, and pointing it at one obtained from
    /// elsewhere is outside what it is built for. Concretely, a corrupt, truncated,
    /// unsorted or mismatched pair can:
    ///
    /// * return confidently wrong answers -- lookups binary-search, so an unsorted index
    ///   reports "not found" for entries that are present. Sortedness is *not* verified
    ///   here, deliberately: it would mean reading the whole index on every open, and a
    ///   production index is hundreds of gigabytes. Use `preimage check` for that.
    /// * terminate the process -- a dictionary with no line terminator makes the
    ///   per-lookup read allocate until the allocator refuses, and Rust aborts on
    ///   allocation failure; the OOM killer may arrive first.
    /// * raise SIGBUS, if the index file is truncated by something else while mapped.
    ///
    /// What it cannot do is read out of bounds: the entry count is derived from the
    /// file's own length and every access is a bounds-checked slice, so a malformed index
    /// panics rather than reading past the mapping. There is no memory-unsafety path from
    /// file contents.
    ///
    /// The index is pinned by the mmap at open, while the dictionary is re-opened by path
    /// on every lookup. Replacing the wordlist under a running process therefore leaves
    /// the index describing the old file and the reads coming from the new one, which
    /// yields wrong plaintexts rather than an error. Replace an index and its dictionary
    /// together, and restart anything holding them.
    pub(crate) fn open(
        algorithm: &'static dyn HashAlgorithm,
        index_path: &Path,
        dict_path: &Path,
    ) -> Result<Self> {
        let index_file = File::open(index_path)?;
        let file_size = index_file.metadata()?.len();

        if file_size % ENTRY_SIZE as u64 != 0 {
            bail!(
                "index file size {} is not a multiple of entry size {}",
                file_size,
                ENTRY_SIZE
            );
        }

        let entry_count = file_size / ENTRY_SIZE as u64;

        // Prove the dictionary is there and readable now, rather than discovering it on
        // the first lookup. Nothing else in `open` touches it -- the path is stored and
        // reopened per lookup -- so without this a table built on a missing or
        // unreadable wordlist registers cleanly and then fails on live traffic, one
        // request at a time. A cracker whose dictionary is absent is not a working
        // cracker, and the place to say so is startup.
        let dict_size = File::open(dict_path)
            .with_context(|| {
                format!(
                    "dictionary {} for index {} could not be opened",
                    dict_path.display(),
                    index_path.display()
                )
            })?
            .metadata()
            .with_context(|| format!("dictionary {} could not be stat'd", dict_path.display()))?
            .len();

        // An index with entries can only resolve them to words in a non-empty file, so
        // this pairing is broken however readable both files are. Catching it here turns
        // a table that answers "not found" for everything into a refusal to start.
        if entry_count > 0 && dict_size == 0 {
            bail!(
                "dictionary {} is empty but index {} has {} entries; the index and \
                 dictionary do not belong together",
                dict_path.display(),
                index_path.display(),
                entry_count
            );
        }

        // SAFETY: `Mmap::map` requires that the file not be modified while mapped -- by
        // anyone, not just by us. A concurrent truncation makes touching the mapped
        // pages raise SIGBUS, which is a signal rather than a panic and cannot be caught.
        //
        // This code cannot establish that property, and no caller of `mmap` on a file
        // can: it is a statement about the whole machine. What discharges it here is a
        // deployment assumption -- the index files are static data owned by the operator,
        // written once by `preimage create`/`sort` and not touched again while a server
        // holds them open. Anything that rewrites an index under a running process may
        // take that process down, and swapping one in place is not a supported update
        // path (see `LookupTable`'s own docs on why the pairing must be replaced
        // wholesale).
        //
        // Saying "we open it read-only and never modify it", as this comment used to,
        // answered a question the contract does not ask.
        let index_mmap = unsafe { Mmap::map(&index_file)? };

        Ok(Self {
            algorithm,
            index_mmap,
            dict_path: dict_path.to_path_buf(),
            entry_count,
        })
    }

    /// Access the algorithm this table uses.
    pub fn algorithm(&self) -> &'static dyn HashAlgorithm {
        self.algorithm
    }

    /// Look up a hex-encoded hash. Returns every match, unbounded.
    ///
    /// Equivalent to `lookup_limited(hash_hex, usize::MAX)` with the count discarded.
    /// Prefer `lookup_limited` where the caller renders or buffers the result: a
    /// collision block is as large as the wordlist makes it, and every entry in it
    /// becomes a retained match.
    pub fn lookup(&self, hash_hex: &str) -> Result<Vec<LookupMatch>> {
        Ok(self.lookup_limited(hash_hex, usize::MAX)?.matches)
    }

    /// Look up a hex-encoded hash, keeping at most `limit` matches.
    ///
    /// The query may be a whole digest or a truncated one of at least four bytes. The
    /// entries searched are those whose stored eight bytes start with the query's first
    /// eight, or with all of it if it is shorter. Each word found is re-hashed, and its
    /// digest decides whether it is a full match, a partial one or a miss: see `classify`.
    ///
    /// Every entry the query selects is still walked — `total_matches` is the true count,
    /// which is the number a caller needs to tell a user that what they are looking at
    /// is a subset. What the limit bounds is what is *retained*: the heap the matches
    /// occupy and, downstream, the size of whatever is rendered from them.
    ///
    /// **Full matches are kept in preference to partial ones.** A cap applied in index
    /// order would be a correctness bug, not just a display one: the exact match can
    /// sit anywhere in the block, so dropping the tail could turn a correct answer into
    /// a confident "not found". Ordering full matches first also happens to put the
    /// answer where a reader looks for it.
    pub fn lookup_limited(&self, hash_hex: &str, limit: usize) -> Result<LookupOutcome> {
        let query = parse_hash_hex(hash_hex)?;
        let entries = self.entries_starting_with(&query[..query.len().min(HASH_PREFIX_LEN)]);
        if entries.is_empty() {
            return Ok(LookupOutcome::default());
        }

        // Full and partial matches are gathered separately so the limit can prefer full
        // ones; each is itself capped, so peak retention is bounded whatever the query
        // selects.
        let mut full_matches: Vec<LookupMatch> = Vec::new();
        let mut partial_matches: Vec<LookupMatch> = Vec::new();
        let mut total_matches: usize = 0;
        let mut dict_file = File::open(&self.dict_path)?;

        for index in entries {
            let word = read_word_at(&mut dict_file, self.get_entry_position(index))?;

            // Neither a word the algorithm rejects nor one whose digest misses the query
            // is counted: total_matches is the number of results that would have been
            // returned unbounded, not the number of index entries visited.
            let Some(digest) = self.algorithm.hash(&word) else {
                continue;
            };
            let Some(kind) = classify(&query, &digest) else {
                continue;
            };
            total_matches += 1;

            match kind {
                MatchKind::Full => {
                    if full_matches.len() < limit {
                        full_matches.push(LookupMatch::Full {
                            plaintext: word,
                            recomputed_hash: digest,
                            algorithm: self.algorithm,
                        });
                    }
                }
                MatchKind::Partial => {
                    if partial_matches.len() < limit {
                        partial_matches.push(LookupMatch::Partial {
                            plaintext: word,
                            recomputed_hash: digest,
                            algorithm: self.algorithm,
                        });
                    }
                }
            }
        }

        let mut matches = full_matches;
        let room = limit.saturating_sub(matches.len());
        matches.extend(partial_matches.into_iter().take(room));

        Ok(LookupOutcome {
            matches,
            total_matches,
        })
    }

    /// The entries whose stored prefix starts with `key`. The index is sorted, so they
    /// are contiguous, beginning at the first entry not below the key.
    fn entries_starting_with(&self, key: &[u8]) -> Range<u64> {
        let first = self.first_entry_at_or_after(key);
        let mut end = first;
        while end < self.entry_count && self.get_entry_prefix(end).starts_with(key) {
            end += 1;
        }
        first..end
    }

    /// The first entry whose stored prefix, compared over `key.len()` bytes, is not
    /// below `key` -- or `entry_count` if every entry is below it.
    fn first_entry_at_or_after(&self, key: &[u8]) -> u64 {
        let (mut low, mut high) = (0, self.entry_count);
        while low < high {
            let middle = low + (high - low) / 2;
            if &self.get_entry_prefix(middle)[..key.len()] < key {
                low = middle + 1;
            } else {
                high = middle;
            }
        }
        low
    }

    /// Read the 8-byte hash prefix of an entry directly from the mmap.
    fn get_entry_prefix(&self, index: u64) -> [u8; HASH_PREFIX_LEN] {
        let offset = index as usize * ENTRY_SIZE;
        let mut prefix = [0u8; HASH_PREFIX_LEN];
        prefix.copy_from_slice(&self.index_mmap[offset..offset + HASH_PREFIX_LEN]);
        prefix
    }

    /// Read the 48-bit LE position of an entry directly from the mmap.
    fn get_entry_position(&self, index: u64) -> u64 {
        let offset = index as usize * ENTRY_SIZE + HASH_PREFIX_LEN;
        let bytes: &[u8; POSITION_LEN] = self.index_mmap[offset..offset + POSITION_LEN]
            .try_into()
            .expect("slice is exactly POSITION_LEN bytes");
        decode_position(bytes)
    }
}

/// The shortest query accepted, in bytes.
///
/// Four bytes is the length of the shortest digests `allthehashes` provides -- Adler-32,
/// the CRC-32 variants, the 32-bit FNVs and Joaat -- so those can be looked up whole,
/// and it makes a 32-bit prefix of a longer hash usable. A query this short selects
/// about one entry in 2^32 by chance, a handful in an index of billions. A floor is
/// still needed because each byte less multiplies that by 256: a query of a byte or two
/// would walk a large share of the dictionary.
const MIN_QUERY_LEN: usize = 4;

/// Parse a hex-encoded hash string into raw bytes.
pub(crate) fn parse_hash_hex(hash_hex: &str) -> Result<Vec<u8>> {
    if !hash_hex.len().is_multiple_of(2) {
        bail!("hash hex string has odd length");
    }
    if hash_hex.len() < MIN_QUERY_LEN * 2 {
        bail!(
            "hash hex string too short (need at least {} hex chars, got {})",
            MIN_QUERY_LEN * 2,
            hash_hex.len()
        );
    }
    let bytes = hex::decode(hash_hex)?;
    Ok(bytes)
}

/// How a word's digest answers a query.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MatchKind {
    Full,
    Partial,
}

/// Judge a word by its digest: a full match, a partial one, or `None` for a miss.
///
/// This is the whole rule. The search that found the word already guarantees some of
/// it -- the word's stored prefix starts with the query's -- but the rule is stated in
/// full here, so it is right whatever produced the candidate.
fn classify(query: &[u8], digest: &[u8]) -> Option<MatchKind> {
    if query == digest {
        return Some(MatchKind::Full);
    }
    // A truncated hash: the query is the start of the digest.
    let is_prefix = digest.starts_with(query);
    // A near miss: the query shares the eight bytes the index stores and differs after
    // them, without being longer than the digest. LM half-cracks are made of these.
    let is_near_miss = query.len() > HASH_PREFIX_LEN
        && query.len() <= digest.len()
        && query[..HASH_PREFIX_LEN] == digest[..HASH_PREFIX_LEN];
    // Anything else is a miss -- including a query longer than the digest, which is
    // never trimmed to fit, not even of the zeros the index pads short digests with.
    (is_prefix || is_near_miss).then_some(MatchKind::Partial)
}

/// Read a word from the dictionary file at the given byte position.
///
/// Reads raw bytes until `\n` (0x0A), then strips trailing `\n` and `\r`.
/// Matching PHP's `trim($word)` in LookupTable.php — which strips all
/// leading/trailing whitespace. However, `createidx.php` uses
/// `trim($word, "\n\r")` which only strips newlines. We match the index
/// creation behavior (strip only `\n`/`\r`) since that's what determines
/// which bytes get hashed.
fn read_word_at(file: &mut File, position: u64) -> Result<Vec<u8>> {
    file.seek(SeekFrom::Start(position))?;
    let mut reader = BufReader::new(file);
    let mut line = Vec::new();
    reader.read_until(b'\n', &mut line)?;
    // Must match IndexBuilder::build exactly, or an index fails to verify its own
    // entries -- see the helper.
    Ok(crate::index::trim_record_separators(&line).to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::index::builder::IndexBuilder;
    use crate::index::sorter::IndexSorter;
    use crate::{Md5, MD5};
    use tempfile::NamedTempFile;

    /// A table whose dictionary is absent must refuse to open. Without this the table
    /// registers cleanly and then fails per request, on live traffic, one at a time.
    #[test]
    fn a_missing_dictionary_is_refused_at_open() {
        let index = build_and_sort(&Md5, &test_words_path());
        let Err(err) = LookupTable::open(MD5, index.path(), Path::new("/nonexistent/words.lst"))
        else {
            panic!("a table with no dictionary must not open");
        };

        let message = format!("{err:#}");
        assert!(
            message.contains("/nonexistent/words.lst"),
            "the error must name the file that is missing: {message}"
        );
        assert!(
            message.contains("could not be opened"),
            "the error must say what went wrong: {message}"
        );
    }

    /// An index with entries cannot resolve any of them against an empty file, so the
    /// pairing is broken however readable both files are.
    #[test]
    fn an_empty_dictionary_under_a_populated_index_is_refused() {
        let index = build_and_sort(&Md5, &test_words_path());
        let empty = NamedTempFile::new().expect("temp file");

        let Err(err) = LookupTable::open(MD5, index.path(), empty.path()) else {
            panic!("an empty dictionary under a populated index must not open");
        };

        let message = format!("{err:#}");
        assert!(
            message.contains("do not belong together"),
            "the error must name the mismatch: {message}"
        );
    }

    /// The check must not reject a legitimately empty pair, or an empty wordlist
    /// becomes impossible to represent.
    #[test]
    fn an_empty_dictionary_under_an_empty_index_is_allowed() {
        let empty_words = NamedTempFile::new().expect("temp file");
        let index = build_and_sort(&Md5, empty_words.path());

        LookupTable::open(MD5, index.path(), empty_words.path())
            .expect("an empty index over an empty dictionary is consistent");
    }

    fn test_words_path() -> std::path::PathBuf {
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join("test_data")
            .join("words.txt")
    }

    fn build_and_sort(algorithm: &dyn HashAlgorithm, wordlist: &Path) -> NamedTempFile {
        let index = NamedTempFile::new().expect("temp file");
        IndexBuilder::build(algorithm, wordlist, index.path(), None).expect("build");
        let mut sorter = IndexSorter::new(1024 * 1024);
        sorter.sort_file(index.path(), None).expect("sort");
        index
    }

    #[test]
    fn test_lookup_known_hash() {
        // "hello" -> MD5 = 5d41402abc4b2a76b9719d911017c592
        let mut wordlist = NamedTempFile::new().expect("temp file");
        std::io::Write::write_all(&mut wordlist, b"hello\n").expect("write");

        let index = build_and_sort(&Md5, wordlist.path());
        let table = LookupTable::open(MD5, index.path(), wordlist.path()).expect("open");

        let matches = table
            .lookup("5d41402abc4b2a76b9719d911017c592")
            .expect("lookup");
        assert_eq!(matches.len(), 1);
        assert!(matches[0].is_full());
        assert_eq!(matches[0].plaintext(), b"hello");
    }

    #[test]
    fn test_lookup_not_found() {
        let mut wordlist = NamedTempFile::new().expect("temp file");
        std::io::Write::write_all(&mut wordlist, b"hello\n").expect("write");

        let index = build_and_sort(&Md5, wordlist.path());
        let table = LookupTable::open(MD5, index.path(), wordlist.path()).expect("open");

        let matches = table
            .lookup("ffffffffffffffffffffffffffffffff")
            .expect("lookup");
        assert!(matches.is_empty());
    }

    #[test]
    fn test_lookup_from_test_words() {
        let index = build_and_sort(&Md5, &test_words_path());
        let table = LookupTable::open(MD5, index.path(), &test_words_path()).expect("open");

        // MD5("apple") = 1f3870be274f6c49b3e31a0c6728957f
        let matches = table
            .lookup("1f3870be274f6c49b3e31a0c6728957f")
            .expect("lookup");
        let full_matches: Vec<_> = matches.iter().filter(|m| m.is_full()).collect();
        assert_eq!(full_matches.len(), 1);
        assert_eq!(full_matches[0].plaintext(), b"apple");
    }

    #[test]
    fn test_lookup_invalid_hex() {
        let mut wordlist = NamedTempFile::new().expect("temp file");
        std::io::Write::write_all(&mut wordlist, b"hello\n").expect("write");
        let index = build_and_sort(&Md5, wordlist.path());
        let table = LookupTable::open(MD5, index.path(), wordlist.path()).expect("open");

        let error_for = |query: &str| match table.lookup(query) {
            Ok(_) => panic!("{query:?} must be refused"),
            Err(err) => format!("{err:#}"),
        };
        assert_eq!(error_for("xyz"), "hash hex string has odd length");
        // Long enough and even, so only the hex decoding can refuse it.
        assert_eq!(
            error_for("zzzzzzzzzzzzzzzz"),
            "Invalid character 'z' at position 0"
        );
        assert_eq!(
            error_for("5d4140"),
            "hash hex string too short (need at least 8 hex chars, got 6)"
        );
    }

    #[test]
    fn parse_hash_hex_accepts_four_bytes_and_up() {
        assert_eq!(
            parse_hash_hex("5d41402a").expect("four bytes"),
            vec![0x5d, 0x41, 0x40, 0x2a]
        );
        assert_eq!(
            parse_hash_hex("5D41402A").expect("uppercase"),
            vec![0x5d, 0x41, 0x40, 0x2a]
        );

        let error_for = |hash_hex: &str| {
            format!(
                "{:#}",
                parse_hash_hex(hash_hex).expect_err("must be refused")
            )
        };
        assert_eq!(
            error_for(""),
            "hash hex string too short (need at least 8 hex chars, got 0)"
        );
        assert_eq!(
            error_for("5d4140"),
            "hash hex string too short (need at least 8 hex chars, got 6)"
        );
        assert_eq!(error_for("5d41402"), "hash hex string has odd length");
        assert_eq!(error_for("5d41402a0"), "hash hex string has odd length");
        assert_eq!(error_for("5d41402z"), "Invalid character 'z' at position 7");
    }

    /// Every branch of the match rule, written in hex so each case reads as it would be
    /// typed.
    #[test]
    fn classify_follows_the_match_rule() {
        // SHA-256("apple"), crc32b("apple") and fnv164("apple").
        let sha256 = "3a7bd3e2360a3d29eea436fcfb7e44c735d117c42d1c1835420b6b9942dd4f1b";
        let crc32b = "a92ed050";
        let fnv164 = "a5020ec51c347217";
        let full = Some(MatchKind::Full);
        let partial = Some(MatchKind::Partial);

        let cases: Vec<(&str, String, &str, Option<MatchKind>)> = vec![
            ("the whole digest", sha256.to_string(), sha256, full),
            ("a whole four-byte digest", crc32b.to_string(), crc32b, full),
            (
                "a whole eight-byte digest",
                fnv164.to_string(),
                fnv164,
                full,
            ),
            (
                "a four-byte prefix",
                sha256[..8].to_string(),
                sha256,
                partial,
            ),
            (
                "an eight-byte prefix",
                sha256[..16].to_string(),
                sha256,
                partial,
            ),
            (
                "a twelve-byte prefix",
                sha256[..24].to_string(),
                sha256,
                partial,
            ),
            (
                "a prefix a byte short",
                sha256[..62].to_string(),
                sha256,
                partial,
            ),
            (
                "a near miss differing in the last byte",
                format!("{}1c", &sha256[..62]),
                sha256,
                partial,
            ),
            (
                "a near miss differing in the ninth byte",
                format!("{}ff{}", &sha256[..16], &sha256[18..]),
                sha256,
                partial,
            ),
            (
                "a twelve-byte near miss",
                format!("{}fd", &sha256[..22]),
                sha256,
                partial,
            ),
            (
                "a different four-byte digest",
                "a92ed051".to_string(),
                crc32b,
                None,
            ),
            (
                "four bytes differing in the last",
                format!("{}e3", &sha256[..6]),
                sha256,
                None,
            ),
            (
                "eight bytes differing in the last",
                format!("{}2a", &sha256[..14]),
                sha256,
                None,
            ),
            (
                "the whole length, differing in the eighth byte",
                format!("{}2a{}", &sha256[..14], &sha256[16..]),
                sha256,
                None,
            ),
            (
                "a four-byte digest with a byte appended",
                format!("{crc32b}00"),
                crc32b,
                None,
            ),
            (
                "a four-byte digest padded with zeros as the index stores it",
                format!("{crc32b}00000000"),
                crc32b,
                None,
            ),
            (
                "an eight-byte digest with a byte appended",
                format!("{fnv164}00"),
                fnv164,
                None,
            ),
            (
                "a long digest with a byte appended",
                format!("{sha256}00"),
                sha256,
                None,
            ),
        ];

        for (what, query, digest, expected) in cases {
            let query = hex::decode(query).expect("hex");
            let digest = hex::decode(digest).expect("hex");
            assert_eq!(classify(&query, &digest), expected, "{what}");
        }
    }

    /// A table over hand-written entries, so the search can be tested against stored
    /// prefixes chosen for their order rather than whatever words hash to.
    fn table_with_prefixes(prefixes: &[&str]) -> (NamedTempFile, NamedTempFile, LookupTable) {
        use crate::index::entry::IndexEntry;
        use std::io::Write;

        let mut index = NamedTempFile::new().expect("temp file");
        for prefix in prefixes {
            let prefix: [u8; HASH_PREFIX_LEN] = hex::decode(prefix)
                .expect("hex")
                .try_into()
                .expect("eight bytes");
            IndexEntry::new(prefix, 0)
                .write_to(&mut index)
                .expect("write");
        }
        index.flush().expect("flush");

        // The search never reads the dictionary, but a populated index must have one.
        let mut dictionary = NamedTempFile::new().expect("temp file");
        dictionary.write_all(b"unused\n").expect("write");
        dictionary.flush().expect("flush");

        let table = LookupTable::open(MD5, index.path(), dictionary.path()).expect("open");
        (index, dictionary, table)
    }

    /// Where each key's entries start and end. An empty range still says where the key
    /// would go, which pins the lower-bound search on its own.
    #[test]
    fn entries_starting_with_a_key_are_found_from_first_to_last() {
        let (_index, _dictionary, table) = table_with_prefixes(&[
            "1111111111111111",
            "2222222200000000",
            "2222222211111111",
            "2222222211111111",
            "22222223aaaaaaaa",
            "eeeeeeeeeeeeeeee",
        ]);

        for (key, expected) in [
            ("00000000", 0..0),         // below every entry
            ("11111111", 0..1),         // the first entry, by a short key
            ("1111111111111111", 0..1), // the first entry, by its whole prefix
            ("1111111111111112", 1..1), // between two entries
            ("22222222", 1..4),         // a short key spanning three stored prefixes
            ("2222222211111111", 2..4), // two identical entries
            ("2222222211111112", 4..4), // just past them
            ("22222223", 4..5),         // a short key selecting one entry
            ("eeeeeeee", 5..6),         // the last entry, by a short key
            ("eeeeeeeeeeeeeeee", 5..6), // the last entry, by its whole prefix
            ("ffffffff", 6..6),         // above every entry: one past the end
        ] {
            let key_bytes = hex::decode(key).expect("hex");
            assert_eq!(table.entries_starting_with(&key_bytes), expected, "{key}");
        }
    }

    #[test]
    fn entries_starting_with_any_key_in_an_empty_index_are_none() {
        let (_index, _dictionary, table) = table_with_prefixes(&[]);

        assert_eq!(table.entries_starting_with(&[0x12, 0x34, 0x56, 0x78]), 0..0);
    }

    #[test]
    fn test_lookup_empty_index() {
        let mut wordlist = NamedTempFile::new().expect("temp file");
        std::io::Write::write_all(&mut wordlist, b"").expect("write");
        let index = build_and_sort(&Md5, wordlist.path());
        let table = LookupTable::open(MD5, index.path(), wordlist.path()).expect("open");

        let matches = table
            .lookup("5d41402abc4b2a76b9719d911017c592")
            .expect("lookup");
        assert!(matches.is_empty());
    }

    #[test]
    fn test_lookup_non_utf8_word() {
        let mut wordlist = NamedTempFile::new().expect("temp file");
        // Write binary word: [0xFF, 0xFE] then newline
        std::io::Write::write_all(&mut wordlist, &[0xFF, 0xFE, b'\n']).expect("write");

        let index = build_and_sort(&Md5, wordlist.path());
        let table = LookupTable::open(MD5, index.path(), wordlist.path()).expect("open");

        // MD5 of raw bytes [0xFF, 0xFE]
        let hash = hex::encode(Md5.hash(&[0xFF, 0xFE]).expect("md5"));
        let matches = table.lookup(&hash).expect("lookup");
        assert_eq!(matches.len(), 1);
        assert!(matches[0].is_full());
        assert_eq!(matches[0].plaintext(), &[0xFF, 0xFE]);
    }
}
