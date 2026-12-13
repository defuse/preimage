use std::path::PathBuf;

use preimage::PreimageOracle;
use preimage::{
    HashAlgorithm, HashResult, IndexFile, Lm, LookupMatch, LookupTable, Md5, Md5Md5, MySql41, Ntlm,
    Sha1, Sha256, Whirlpool, ADLER32, CRC32, CRC32B, CRC32C, FNV132, FNV164, FNV1A32, FNV1A64,
    JOAAT, LM, MD5, MD5MD5, MYSQL41, NTLM, SHA1, SHA256, WHIRLPOOL,
};
use tempfile::NamedTempFile;

fn test_data_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("test_data")
}

fn test_words_path() -> PathBuf {
    test_data_path().join("words.txt")
}

/// Lines in `tests/test_data/words.txt`. Every algorithm tested here accepts all of
/// them, so a build must write exactly this many entries -- the count is deterministic,
/// so the assertions may as well be exact.
const WORDS_IN_FIXTURE: u64 = 224;

/// Entries in the `ZzZz` collision block of the committed PHP-built indexes.
const ZZZZ_COLLISION_BLOCK: usize = 216;

/// Every distinct word in `tests/test_data/words.txt`, with how many times it appears.
const FIXTURE_WORD_COUNTS: [(&str, usize); 8] = [
    ("ZzZz", ZZZZ_COLLISION_BLOCK),
    ("grape", 2),
    ("zρπΣ", 1),
    ("orange", 1),
    ("gr33ce!", 1),
    ("fruit", 1),
    ("banana", 1),
    ("apple", 1),
];

fn build_sort_verify(algorithm: &dyn HashAlgorithm) -> NamedTempFile {
    let words = test_words_path();
    let temp = NamedTempFile::new().expect("temp file");

    let index = IndexFile::build(algorithm, &words, temp.path(), None).expect("build failed");
    assert_eq!(
        index.entry_count().expect("entry count"),
        WORDS_IN_FIXTURE,
        "{} must index every word in the fixture. This was `> 0`, which passes on an \
         index truncated to a single entry -- and a build interrupted mid-write leaves \
         exactly that: an entry-aligned file IndexFile::open accepts and check_sorted \
         calls sorted, because a prefix of a sorted sequence is sorted.",
        algorithm.name()
    );

    index.sort(1024 * 1024, None).expect("sort failed");

    assert!(
        index.check_sorted(None).expect("check failed"),
        "index should be sorted for algorithm {}",
        algorithm.name()
    );

    temp
}

/// A match reduced to the fields these tests pin down, so a whole result is compared
/// with one `assert_eq!` and a failure prints all of it.
#[derive(Debug, PartialEq)]
struct Found {
    plaintext: String,
    is_full: bool,
    recomputed_hash: String,
}

impl Found {
    fn full(plaintext: &str, recomputed_hash: &str) -> Self {
        Self {
            plaintext: plaintext.to_string(),
            is_full: true,
            recomputed_hash: recomputed_hash.to_string(),
        }
    }

    fn partial(plaintext: &str, recomputed_hash: &str) -> Self {
        Self {
            plaintext: plaintext.to_string(),
            is_full: false,
            recomputed_hash: recomputed_hash.to_string(),
        }
    }

    fn from_match(lookup_match: &LookupMatch) -> Self {
        Self {
            plaintext: lookup_match.plaintext_lossy().into_owned(),
            is_full: lookup_match.is_full(),
            recomputed_hash: hex::encode(lookup_match.recomputed_hash()),
        }
    }
}

fn found_in(matches: &[LookupMatch]) -> Vec<Found> {
    matches.iter().map(Found::from_match).collect()
}

/// A sorted index over the fixture, opened for lookup. The index file is returned too,
/// so it outlives the table built on it.
fn fixture_table(algorithm: &'static dyn HashAlgorithm) -> (NamedTempFile, LookupTable) {
    let index = build_sort_verify(algorithm);
    let table = IndexFile::open(index.path())
        .into_lookup_table(algorithm, &test_words_path())
        .expect("open");
    (index, table)
}

/// Look `digest` up and assert the result is exactly `count` full matches of `word`,
/// and nothing else: no fewer, no more, no partial matches alongside.
fn assert_finds_only(table: &LookupTable, digest: &str, word: &str, count: usize) {
    let matches = table.lookup(digest).expect("lookup");
    let expected: Vec<Found> = (0..count).map(|_| Found::full(word, digest)).collect();
    assert_eq!(found_in(&matches), expected, "{digest}");
}

/// One oracle result as (table label, match) pairs, with the total the tables held.
fn found_by_table<'a>(result: &HashResult<'a>) -> (Vec<(&'a str, Found)>, usize) {
    match result {
        HashResult::Lookup {
            matches,
            total_matches,
            ..
        } => (
            matches
                .iter()
                .map(|m| (m.table_label, Found::from_match(&m.lookup_match)))
                .collect(),
            *total_matches,
        ),
        HashResult::InvalidFormat { input } => {
            panic!("{input:?} was rejected as InvalidFormat, but should have been looked up")
        }
    }
}

// ============================================================
// Cross-implementation: Rust cracks hashes against PHP+C indexes
// ============================================================
//
// These tests open sorted index files generated by the original PHP
// createidx.php + C sortidx, and verify that the Rust lookup code
// can crack known hashes against them.

#[test]
fn test_crack_against_php_md5_index() {
    let ref_idx = test_data_path().join("md5_sorted_reference.idx");
    let words = test_words_path();
    let table = IndexFile::open(&ref_idx)
        .into_lookup_table(MD5, &words)
        .expect("open PHP md5 index");

    // MD5("apple")
    assert_finds_only(&table, "1f3870be274f6c49b3e31a0c6728957f", "apple", 1);
    // MD5("banana")
    assert_finds_only(&table, "72b302bf297a228a75730123efef7c41", "banana", 1);
    // MD5("orange")
    assert_finds_only(&table, "fe01d67a002dfa0f3ac084298142eccd", "orange", 1);
    // MD5("fruit")
    assert_finds_only(&table, "e0deff349b2c61f5f796ccaa344a4930", "fruit", 1);
    // MD5("grape"), which the fixture lists twice
    assert_finds_only(&table, "b781cbb29054db12f88f08c6e161c199", "grape", 2);

    // MD5("ZzZz"): a large collision block of 216 identical entries, all of which must
    // come back. This was `>= 200`, which tolerates losing up to sixteen entries --
    // exactly the silent partial walk a truncated index or a dropped candidate produces.
    assert_finds_only(
        &table,
        "0ad6b8c945189cf69fbb9850c4f8aa37",
        "ZzZz",
        ZZZZ_COLLISION_BLOCK,
    );

    // Not in wordlist
    let matches = table
        .lookup("ffffffffffffffffffffffffffffffff")
        .expect("lookup");
    assert!(matches.is_empty(), "bogus hash should not match");
}

#[test]
fn test_crack_against_php_sha1_index() {
    let ref_idx = test_data_path().join("sha1_sorted_reference.idx");
    let words = test_words_path();
    let table = IndexFile::open(&ref_idx)
        .into_lookup_table(SHA1, &words)
        .expect("open PHP sha1 index");

    // SHA1("apple")
    assert_finds_only(
        &table,
        "d0be2dc421be4fcd0172e5afceea3970e2f3d940",
        "apple",
        1,
    );
    // SHA1("banana")
    assert_finds_only(
        &table,
        "250e77f12a5ab6972a0895d290c4792f0a326ea8",
        "banana",
        1,
    );
    // SHA1("orange")
    assert_finds_only(
        &table,
        "ef0ebbb77298e1fbd81f756a4efc35b977c93dae",
        "orange",
        1,
    );
    // SHA1("gr33ce!")
    let gr33ce_hash = hex::encode(Sha1.hash(b"gr33ce!").expect("hash"));
    assert_finds_only(&table, &gr33ce_hash, "gr33ce!", 1);
}

#[test]
fn test_crack_against_php_ntlm_index() {
    let ref_idx = test_data_path().join("ntlm_sorted_reference.idx");
    let words = test_words_path();
    let table = IndexFile::open(&ref_idx)
        .into_lookup_table(NTLM, &words)
        .expect("open PHP NTLM index");

    // NTLM("apple")
    assert_finds_only(&table, "5ebe7dfa074da8ee8aef1faa2bbde876", "apple", 1);
    // NTLM("banana")
    assert_finds_only(&table, "af5432a79b941528fa7fac9e7e391651", "banana", 1);
    // NTLM("ZzZz"): the whole collision block, as for MD5. This was `>= 200`.
    assert_finds_only(
        &table,
        "5cf4a2416fbd803b86291fb31a3deb1d",
        "ZzZz",
        ZZZZ_COLLISION_BLOCK,
    );
}

#[test]
fn test_rust_checker_validates_php_sorted_index() {
    for name in [
        "md5_sorted_reference.idx",
        "sha1_sorted_reference.idx",
        "ntlm_sorted_reference.idx",
    ] {
        let path = test_data_path().join(name);
        let index = IndexFile::open(&path);
        assert!(
            index.check_sorted(None).expect("check failed"),
            "Rust checker should confirm PHP+C-sorted index {name} is sorted"
        );
    }
}

// ============================================================
// Per-algorithm end-to-end tests (Rust creates + sorts + looks up)
// ============================================================

/// Every word in the fixture is found by its full hash: exactly as many full matches as
/// the fixture has copies of it, and nothing else. Between them the words land at both
/// ends of each sorted index and in its largest collision block.
#[test]
fn every_fixture_word_is_found_by_its_full_hash() {
    let fixture = std::fs::read_to_string(test_words_path()).expect("read fixture");
    for (word, count) in FIXTURE_WORD_COUNTS {
        assert_eq!(
            fixture.lines().filter(|line| *line == word).count(),
            count,
            "test premise: {word:?} appears {count} times in the fixture"
        );
    }
    assert_eq!(
        FIXTURE_WORD_COUNTS
            .iter()
            .map(|(_, count)| *count as u64)
            .sum::<u64>(),
        WORDS_IN_FIXTURE,
        "test premise: these are all the words in the fixture"
    );

    for algorithm in [MD5, SHA1, SHA256, NTLM, LM, WHIRLPOOL, FNV164] {
        let (_index, table) = fixture_table(algorithm);
        for (word, count) in FIXTURE_WORD_COUNTS {
            let digest = hex::encode(algorithm.hash(word.as_bytes()).expect("hash"));
            assert_finds_only(&table, &digest, word, count);
        }
    }
}

#[test]
fn test_md5_end_to_end() {
    let (_index, table) = fixture_table(MD5);
    assert_finds_only(&table, "1f3870be274f6c49b3e31a0c6728957f", "apple", 1);
}

#[test]
fn test_sha1_end_to_end() {
    let (_index, table) = fixture_table(SHA1);
    assert_finds_only(
        &table,
        "d0be2dc421be4fcd0172e5afceea3970e2f3d940",
        "apple",
        1,
    );
}

#[test]
fn test_sha256_end_to_end() {
    let (_index, table) = fixture_table(SHA256);
    assert_finds_only(&table, SHA256_OF_APPLE, "apple", 1);
}

#[test]
fn test_ntlm_end_to_end() {
    let (_index, table) = fixture_table(NTLM);
    assert_finds_only(&table, "5ebe7dfa074da8ee8aef1faa2bbde876", "apple", 1);
}

#[test]
fn test_lm_end_to_end() {
    let (_index, table) = fixture_table(LM);
    let expected_hash = hex::encode(Lm.hash(b"apple").expect("hash"));
    assert_finds_only(&table, &expected_hash, "apple", 1);
}

#[test]
fn test_md5md5_end_to_end() {
    let (_index, table) = fixture_table(MD5MD5);
    let expected_hash = hex::encode(Md5Md5.hash(b"apple").expect("hash"));
    assert_finds_only(&table, &expected_hash, "apple", 1);
}

#[test]
fn test_mysql41_end_to_end() {
    let (_index, table) = fixture_table(MYSQL41);
    let expected_hash = hex::encode(MySql41.hash(b"apple").expect("hash"));
    assert_finds_only(&table, &expected_hash, "apple", 1);
}

#[test]
fn test_whirlpool_end_to_end() {
    let (_index, table) = fixture_table(WHIRLPOOL);
    let expected_hash = hex::encode(Whirlpool.hash(b"apple").expect("hash"));
    assert_finds_only(&table, &expected_hash, "apple", 1);
}

// ============================================================
// Oracle integration
// ============================================================

#[test]
fn test_oracle_multi_algorithm() {
    let words = test_words_path();
    let md5_temp = build_sort_verify(&Md5);
    let sha1_temp = build_sort_verify(&Sha1);

    let mut oracle = PreimageOracle::new();
    oracle
        .register("md5", MD5, md5_temp.path(), &words)
        .expect("register md5");
    oracle
        .register("sha1", SHA1, sha1_temp.path(), &words)
        .expect("register sha1");

    let md5_hash = hex::encode(Md5.hash(b"banana").expect("hash"));
    let sha1_hash = hex::encode(Sha1.hash(b"banana").expect("hash"));

    let results = oracle.crack(&[&md5_hash, &sha1_hash], false).expect("crack");
    assert_eq!(results.len(), 2);

    // Each hash is answered by its own table, and only by it.
    assert_eq!(
        found_by_table(&results[0]),
        (vec![("md5", Found::full("banana", &md5_hash))], 1)
    );
    assert_eq!(
        found_by_table(&results[1]),
        (vec![("sha1", Found::full("banana", &sha1_hash))], 1)
    );
}

// ============================================================
// Collision block handling
// ============================================================

#[test]
fn test_duplicate_hash_prefix_collision_block() {
    let (_index, table) = fixture_table(MD5);

    // The whole 'ZzZz' collision block must come back, every entry a full match, found
    // from the first entry of the block. This was `>= 200`, which tolerates losing up to
    // sixteen entries, and then counted only full matches, which tolerates stray partial
    // ones.
    let zzzz_hash = hex::encode(Md5.hash(b"ZzZz").expect("hash"));
    assert_finds_only(&table, &zzzz_hash, "ZzZz", ZZZZ_COLLISION_BLOCK);
}

/// CrackStation's production NTLM index was built by PHP versions that had a bug:
/// when `iconv` rejected a word as invalid UTF-8, `createidx.php` wrote an index
/// entry for it anyway. Two vintages exist — before defuse/crackstation-hashdb@74a1329
/// the entry got NTLM("") as its prefix, and between 74a1329 and 3aaf57b (which
/// announced the skip without a `continue`) it got eight zero bytes.
///
/// Either way the entry points at a word NTLM cannot hash. Looking such a hash up
/// must not panic and must not report the unhashable word as a match — the candidate
/// simply fails to verify.
fn write_poisoned_ntlm_index(bogus_prefix: [u8; 8]) -> (NamedTempFile, NamedTempFile) {
    use std::io::Write;

    // Byte 0: an invalid UTF-8 word. Byte 3: "hello", which NTLM hashes fine.
    let mut words = NamedTempFile::new().expect("temp file");
    words.write_all(&[0xFF, 0xFE, b'\n']).expect("write");
    words.write_all(b"hello\n").expect("write");
    words.flush().expect("flush");

    // NTLM("hello"), the one legitimate entry.
    let hello_hash = Ntlm.hash(b"hello").expect("ntlm hashes ascii");
    let mut hello_prefix = [0u8; 8];
    hello_prefix.copy_from_slice(&hello_hash[..8]);

    let entry = |prefix: [u8; 8], position: u64| {
        let mut e = prefix.to_vec();
        e.extend_from_slice(&position.to_le_bytes()[..6]);
        e
    };

    // The index must be sorted by prefix for binary search to find anything.
    let mut entries = vec![entry(hello_prefix, 3), entry(bogus_prefix, 0)];
    entries.sort();

    let mut index = NamedTempFile::new().expect("temp file");
    for e in &entries {
        index.write_all(e).expect("write");
    }
    index.flush().expect("flush");

    (index, words)
}

#[test]
fn test_php_ntlm_bug_entry_is_not_reported_as_a_match() {
    // NTLM("") = 31d6cfe0d16ae931b73c59d7e0c089c0 — also the empty-password hash,
    // so this is a query real users actually submit.
    let empty_ntlm = "31d6cfe0d16ae931b73c59d7e0c089c0";
    let mut bogus = [0u8; 8];
    bogus.copy_from_slice(&hex::decode(&empty_ntlm[..16]).expect("hex")[..]);

    let (index, words) = write_poisoned_ntlm_index(bogus);
    let table = IndexFile::open(index.path())
        .into_lookup_table(NTLM, words.path())
        .expect("open poisoned index");

    let matches = table.lookup(empty_ntlm).expect("lookup must not error");
    assert_eq!(
        matches.len(),
        0,
        "the unhashable word must not be reported as a match"
    );

    // The legitimate entry in the same index still works.
    let hello_hex = hex::encode(Ntlm.hash(b"hello").expect("hash"));
    let hello_matches = table.lookup(&hello_hex).expect("lookup");
    assert_eq!(hello_matches.len(), 1);
    assert_eq!(hello_matches[0].plaintext(), b"hello");
    assert!(hello_matches[0].is_full());
}

#[test]
fn test_php_ntlm_bug_zero_prefix_vintage_is_not_reported_as_a_match() {
    let (index, words) = write_poisoned_ntlm_index([0u8; 8]);
    let table = IndexFile::open(index.path())
        .into_lookup_table(NTLM, words.path())
        .expect("open poisoned index");

    let matches = table.lookup("0000000000000000").expect("lookup must not error");
    assert_eq!(
        matches.len(),
        0,
        "the zero-prefix bug entry must not be reported as a match"
    );
}

#[test]
fn test_oracle_batch_survives_poisoned_ntlm_entry() {
    let (index, words) = write_poisoned_ntlm_index({
        let mut b = [0u8; 8];
        b.copy_from_slice(&hex::decode("31d6cfe0d16ae931").expect("hex")[..]);
        b
    });

    let mut oracle = PreimageOracle::new();
    oracle
        .register("ntlm", NTLM, index.path(), words.path())
        .expect("register");

    let hello_hex = hex::encode(Ntlm.hash(b"hello").expect("hash"));
    let results = oracle
        .crack(
            &[
                hello_hex.as_str(),
                "31d6cfe0d16ae931b73c59d7e0c089c0",
                "notahash",
            ],
            false,
        )
        .expect("crack must not error on a poisoned index");

    assert_eq!(results.len(), 3);

    assert_eq!(
        found_by_table(&results[0]),
        (vec![("ntlm", Found::full("hello", &hello_hex))], 1)
    );

    // A word the algorithm cannot hash is neither returned nor counted.
    assert_eq!(
        found_by_table(&results[1]),
        (Vec::new(), 0),
        "poisoned entry must yield no matches, not a bogus plaintext"
    );

    match &results[2] {
        HashResult::InvalidFormat { input } => assert_eq!(input, "notahash"),
        _ => panic!("expected InvalidFormat for \"notahash\""),
    }
}

/// CrackStation's production REALUNIQ.lst contains an empty line, confirmed on the
/// live PHP server: sha256("") cracks and returns the empty string. SHA-256 accepts
/// any byte string, so nothing but the empty word can verify against that hash —
/// the dictionary really does hold a zero-length word.
///
/// Both the builder and the lookup must therefore treat the empty word as ordinary
/// data. If a future change started dropping empty lines, NTLM("") and sha256("")
/// would silently stop cracking and diverge from the PHP behavior.
#[test]
fn test_empty_word_in_wordlist_cracks_to_empty_plaintext() {
    use std::io::Write;

    let mut words = NamedTempFile::new().expect("temp file");
    words.write_all(b"apple\n\nbanana\n").expect("write");
    words.flush().expect("flush");

    for algorithm in [NTLM, SHA256] {
        let index_file = NamedTempFile::new().expect("temp file");
        let index = IndexFile::build(algorithm, words.path(), index_file.path(), None)
            .expect("build failed");
        assert_eq!(
            index.entry_count().expect("entry count"),
            3,
            "the empty line must be indexed alongside apple and banana for {}",
            algorithm.name()
        );
        index.sort(1024 * 1024, None).expect("sort failed");

        let table = IndexFile::open(index_file.path())
            .into_lookup_table(algorithm, words.path())
            .expect("open");

        let empty_hash = hex::encode(algorithm.hash(b"").expect("hashes the empty string"));
        let matches = table.lookup(&empty_hash).expect("lookup");

        assert_eq!(
            matches.len(),
            1,
            "{} hash of the empty string should match exactly one word",
            algorithm.name()
        );
        assert_eq!(matches[0].plaintext(), b"", "plaintext must be the empty word");
        assert!(matches[0].is_full(), "must be a full match, not a prefix match");
    }
}

// ============================================================
// Short queries: hash prefixes and complete short digests
// ============================================================
//
// A query does not have to be a whole digest. Against any one table, a word is:
//
// * a full match when the query is the word's whole digest;
// * a partial match when the query is a prefix of the word's digest, of any length from
//   the floor to one byte short of the whole. The CLI prints the full digest beside it;
// * also a partial match -- a near miss -- when the query agrees with the first eight
//   bytes of the digest, which are what the index stores, and differs after them. LM's
//   independent halves make these common: they reveal the first half of a password
//   whose second half is not in the dictionary;
// * no match otherwise: when the query differs from the digest within its first eight
//   bytes, or is longer than the digest. A query is never trimmed to fit, not even of
//   the zeros the index pads short digests with.
//
// The shortest query accepted is four bytes (eight hex characters). That is the length
// of the shortest digests `allthehashes` provides -- Adler-32, the CRC-32 variants, the
// 32-bit FNVs and Joaat -- so those can be looked up whole (issue #3), and it is short
// enough that a 32-bit prefix of a longer hash is usable. A floor is still needed: a one-
// or two-byte query would select a large fraction of the index. Queries are whole bytes,
// so an odd number of hex characters is refused.
//
// A four-byte query is ambiguous. It is both a complete CRC-32 and the first four bytes
// of a SHA-256, and nothing in the input says which, so it is looked up as both.

/// SHA-256("apple"), which the prefix tests truncate.
const SHA256_OF_APPLE: &str = "3a7bd3e2360a3d29eea436fcfb7e44c735d117c42d1c1835420b6b9942dd4f1b";

/// A sorted index over an arbitrary wordlist.
fn build_sorted_index(algorithm: &dyn HashAlgorithm, wordlist: &std::path::Path) -> NamedTempFile {
    let index_file = NamedTempFile::new().expect("temp file");
    let index = IndexFile::build(algorithm, wordlist, index_file.path(), None).expect("build");
    index.sort(1024 * 1024, None).expect("sort");
    index_file
}

/// Eight bytes is exactly what the index stores per entry, so the search key is the
/// query itself. The other 24 bytes are unconfirmed, so the hit is partial.
#[test]
fn sha256_64_bit_prefix_finds_the_word() {
    let (_index, table) = fixture_table(SHA256);

    let matches = table.lookup(&SHA256_OF_APPLE[..16]).expect("lookup");

    assert_eq!(
        found_in(&matches),
        vec![Found::partial("apple", SHA256_OF_APPLE)]
    );
}

/// Four bytes is shorter than the stored prefix, so finding it means searching for
/// every entry that starts with the query -- zero-padding it to eight bytes would look
/// for a digest beginning `3a7bd3e200000000`, which "apple" does not have.
#[test]
fn sha256_32_bit_prefix_finds_the_word() {
    let (_index, table) = fixture_table(SHA256);

    let matches = table.lookup(&SHA256_OF_APPLE[..8]).expect("lookup");

    assert_eq!(
        found_in(&matches),
        vec![Found::partial("apple", SHA256_OF_APPLE)]
    );
}

/// Hex is case-insensitive: an uppercase digest or prefix finds what the lowercase one
/// does, and the digest shown is the word's own, in lowercase. CrackStation passes
/// submissions through as typed.
#[test]
fn an_uppercase_query_finds_what_the_lowercase_one_does() {
    let (_index, table) = fixture_table(SHA256);
    let uppercase = SHA256_OF_APPLE.to_uppercase();

    let matches = table.lookup(&uppercase).expect("lookup");
    assert_eq!(
        found_in(&matches),
        vec![Found::full("apple", SHA256_OF_APPLE)]
    );

    let matches = table.lookup(&uppercase[..16]).expect("lookup");
    assert_eq!(
        found_in(&matches),
        vec![Found::partial("apple", SHA256_OF_APPLE)]
    );
}

/// Three bytes is under the floor, even though this query would match: SHA-256("apple")
/// does start `3a7bd3`.
#[test]
fn a_query_shorter_than_four_bytes_is_refused() {
    let (_index, table) = fixture_table(SHA256);

    let Err(err) = table.lookup(&SHA256_OF_APPLE[..6]) else {
        panic!("a three-byte query must be refused");
    };

    assert_eq!(
        format!("{err:#}"),
        "hash hex string too short (need at least 8 hex chars, got 6)"
    );
}

/// The whole digest of a four-byte algorithm is a full match: every byte of it was
/// given and every byte agrees. The expected digest is written out rather than
/// computed, so the test also says what a user would actually paste.
fn assert_complete_digest_is_a_full_match(
    algorithm: &'static dyn HashAlgorithm,
    digest_of_apple: &str,
) {
    assert_eq!(
        hex::encode(algorithm.hash(b"apple").expect("hash")),
        digest_of_apple,
        "test premise: {}(\"apple\")",
        algorithm.name()
    );
    let (_index, table) = fixture_table(algorithm);

    let matches = table.lookup(digest_of_apple).expect("lookup");

    assert_eq!(
        found_in(&matches),
        vec![Found::full("apple", digest_of_apple)],
        "{}",
        algorithm.name()
    );
}

#[test]
fn complete_adler32_digest_is_a_full_match() {
    assert_complete_digest_is_a_full_match(ADLER32, "06370213");
}

#[test]
fn complete_crc32_digest_is_a_full_match() {
    assert_complete_digest_is_a_full_match(CRC32, "2536fe7d");
}

#[test]
fn complete_crc32b_digest_is_a_full_match() {
    assert_complete_digest_is_a_full_match(CRC32B, "a92ed050");
}

#[test]
fn complete_crc32c_digest_is_a_full_match() {
    assert_complete_digest_is_a_full_match(CRC32C, "95cb3a6a");
}

#[test]
fn complete_fnv132_digest_is_a_full_match() {
    assert_complete_digest_is_a_full_match(FNV132, "04010657");
}

#[test]
fn complete_fnv1a32_digest_is_a_full_match() {
    assert_complete_digest_is_a_full_match(FNV1A32, "10bc2abf");
}

#[test]
fn complete_joaat_digest_is_a_full_match() {
    assert_complete_digest_is_a_full_match(JOAAT, "88f08ef3");
}

/// Eight-byte digests fill the stored prefix exactly, so they have always worked. They
/// are the boundary between digests the index pads and digests it truncates, and must
/// keep working whatever is done for the shorter ones.
#[test]
fn complete_fnv164_digest_is_a_full_match() {
    assert_complete_digest_is_a_full_match(FNV164, "a5020ec51c347217");
}

#[test]
fn complete_fnv1a64_digest_is_a_full_match() {
    assert_complete_digest_is_a_full_match(FNV1A64, "f74a62a458befdbf");
}

/// Every length from the floor to the whole digest, so that neither a query shorter
/// than the stored prefix, nor one between it and the digest's length, is a special
/// case that happens to work only at the lengths tested above.
#[test]
fn every_sha256_prefix_from_4_to_32_bytes_finds_the_word() {
    let (_index, table) = fixture_table(SHA256);

    for length in 4..=32 {
        let query = &SHA256_OF_APPLE[..length * 2];

        let matches = table.lookup(query).expect("lookup");

        let expected = if length == 32 {
            Found::full("apple", SHA256_OF_APPLE)
        } else {
            Found::partial("apple", SHA256_OF_APPLE)
        };
        assert_eq!(found_in(&matches), vec![expected], "{length}-byte prefix");
    }
}

/// Words made for this: three whose SHA-256s share their first four bytes and differ
/// after, and two neighbours that share only the first three. Found by hashing 2^25
/// candidates and sorting.
const BELOW_THE_PREFIX_RANGE: &str = "prefix-range-32281983"; // 0643f3b6...
const IN_THE_PREFIX_RANGE: [(&str, &str); 3] = [
    (
        "prefix-range-14364094",
        "0643f3e23b7f86198ab2510bf17ca2d88510137ec50c194b0b13b49122262759",
    ),
    (
        "prefix-range-24660407",
        "0643f3e2e05babcd63b0b39c30077b3e13fdce39c7212272fd983510c712f276",
    ),
    (
        "prefix-range-20320765",
        "0643f3e2ec6374215db4f4a083a1f971f062b41641d9ba7eefee8fd82c4f32f4",
    ),
];
const ABOVE_THE_PREFIX_RANGE: &str = "prefix-range-24133534"; // 0643f3e4...
const SHARED_PREFIX: &str = "0643f3e2";

/// A table over `words`, written one per line in the order given. The wordlist and
/// index files are returned too, so they outlive the table built on them.
fn table_over(
    algorithm: &'static dyn HashAlgorithm,
    words: &[&str],
) -> (NamedTempFile, NamedTempFile, LookupTable) {
    use std::io::Write;

    let mut wordlist = NamedTempFile::new().expect("temp file");
    for word in words {
        writeln!(wordlist, "{word}").expect("write");
    }
    wordlist.flush().expect("flush");
    let index = build_sorted_index(algorithm, wordlist.path());
    let table = IndexFile::open(index.path())
        .into_lookup_table(algorithm, wordlist.path())
        .expect("open");
    (wordlist, index, table)
}

/// The order of matches within a range is not part of the contract, so compare them
/// sorted.
fn sorted(mut found: Vec<Found>) -> Vec<Found> {
    found.sort_by(|left, right| left.recomputed_hash.cmp(&right.recomputed_hash));
    found
}

fn in_the_prefix_range_found() -> Vec<Found> {
    sorted(
        IN_THE_PREFIX_RANGE
            .iter()
            .map(|(word, digest)| Found::partial(word, digest))
            .collect(),
    )
}

/// A prefix shorter than the stored eight bytes spans entries with different stored
/// prefixes. All of them must come back, and nothing either side: the neighbours agree
/// on three of the four bytes, so a search that stops at the wrong byte includes them.
#[test]
fn a_32_bit_prefix_finds_every_word_that_starts_with_it_and_no_others() {
    for (word, digest) in IN_THE_PREFIX_RANGE {
        assert_eq!(
            hex::encode(Sha256.hash(word.as_bytes()).expect("hash")),
            digest,
            "test premise: SHA-256({word:?})"
        );
    }
    assert!(
        hex::encode(
            Sha256
                .hash(BELOW_THE_PREFIX_RANGE.as_bytes())
                .expect("hash")
        )
        .starts_with("0643f3b6"),
        "test premise: the lower neighbour shares three bytes"
    );
    assert!(
        hex::encode(
            Sha256
                .hash(ABOVE_THE_PREFIX_RANGE.as_bytes())
                .expect("hash")
        )
        .starts_with("0643f3e4"),
        "test premise: the upper neighbour shares three bytes"
    );

    // Scrambled, so the wordlist's order is not the index's.
    let (_wordlist, _index, table) = table_over(
        SHA256,
        &[
            IN_THE_PREFIX_RANGE[2].0,
            ABOVE_THE_PREFIX_RANGE,
            IN_THE_PREFIX_RANGE[0].0,
            BELOW_THE_PREFIX_RANGE,
            IN_THE_PREFIX_RANGE[1].0,
        ],
    );

    let matches = table.lookup(SHARED_PREFIX).expect("lookup");
    assert_eq!(sorted(found_in(&matches)), in_the_prefix_range_found());

    // The gaps either side of the range hold nothing, though both neighbours are a
    // single entry away.
    for gap in ["0643f3e1", "0643f3e3"] {
        let matches = table.lookup(gap).expect("lookup");
        assert_eq!(found_in(&matches), Vec::<Found>::new(), "{gap}");
    }
}

/// The same range when it is the whole index, so it starts at the first entry and ends
/// at the last: the edges a range search is most likely to get wrong by one.
#[test]
fn a_32_bit_prefix_range_that_is_the_whole_index_is_found_whole() {
    let words: Vec<&str> = IN_THE_PREFIX_RANGE.iter().map(|(word, _)| *word).collect();
    let (_wordlist, _index, table) = table_over(SHA256, &words);

    let matches = table.lookup(SHARED_PREFIX).expect("lookup");

    assert_eq!(sorted(found_in(&matches)), in_the_prefix_range_found());
}

/// The per-lookup limit caps what a prefix range retains, as it does a collision block,
/// and the total still counts the whole range.
#[test]
fn a_prefix_range_larger_than_the_limit_is_capped_and_counted() {
    let (_wordlist, _index, table) = table_over(
        SHA256,
        &[
            IN_THE_PREFIX_RANGE[0].0,
            IN_THE_PREFIX_RANGE[1].0,
            IN_THE_PREFIX_RANGE[2].0,
            BELOW_THE_PREFIX_RANGE,
            ABOVE_THE_PREFIX_RANGE,
        ],
    );

    let outcome = table.lookup_limited(SHARED_PREFIX, 2).expect("lookup");

    assert_eq!(outcome.total_matches, 3);
    let retained = sorted(found_in(&outcome.matches));
    assert_eq!(retained.len(), 2);
    assert_ne!(retained[0], retained[1]);
    let in_range = in_the_prefix_range_found();
    for found in &retained {
        assert!(
            in_range.contains(found),
            "{found:?} is not one of the words in the range"
        );
    }
}

/// Four-byte queries that sort before the first entry and after the last find nothing,
/// rather than reading off either end of the index.
#[test]
fn a_four_byte_query_beyond_either_end_of_the_index_finds_nothing() {
    let (_index, table) = fixture_table(SHA256);

    for query in ["00000000", "ffffffff"] {
        let matches = table.lookup(query).expect("lookup");
        assert_eq!(found_in(&matches), Vec::<Found>::new(), "{query}");
    }
}

/// A query longer than the digest is never trimmed to fit. The index stores a four-byte
/// digest zero-padded to eight bytes, so the digest followed by zeros finds its entry by
/// the stored bytes -- but it is not the digest. Nor is an eight-byte digest with a byte
/// appended, though its first eight bytes are exactly what is stored, nor a SHA-256
/// with one appended.
#[test]
fn a_query_longer_than_the_digest_matches_nothing() {
    let (_crc32b_index, crc32b_table) = fixture_table(CRC32B);
    for query in ["a92ed05000000000", "a92ed05000", "a92ed0500000000000"] {
        let matches = crc32b_table.lookup(query).expect("lookup");
        assert_eq!(found_in(&matches), Vec::<Found>::new(), "crc32b, {query}");
    }

    let (_fnv164_index, fnv164_table) = fixture_table(FNV164);
    let matches = fnv164_table.lookup("a5020ec51c34721700").expect("lookup");
    assert_eq!(found_in(&matches), Vec::<Found>::new(), "fnv164");

    let (_sha256_index, sha256_table) = fixture_table(SHA256);
    let matches = sha256_table
        .lookup(&format!("{SHA256_OF_APPLE}00"))
        .expect("lookup");
    assert_eq!(found_in(&matches), Vec::<Found>::new(), "sha256");
}

/// What partial has always meant, kept: a query that agrees on the first eight bytes
/// and then disagrees is still reported, as a near miss with the real digest beside it.
#[test]
fn a_query_that_agrees_on_the_first_8_bytes_and_then_differs_is_partial() {
    let (_index, table) = fixture_table(SHA256);
    let full_length_with_last_byte_changed = format!("{}1c", &SHA256_OF_APPLE[..62]);
    let twelve_bytes_with_last_byte_changed = format!("{}fd", &SHA256_OF_APPLE[..22]);

    for query in [
        full_length_with_last_byte_changed,
        twelve_bytes_with_last_byte_changed,
    ] {
        let matches = table.lookup(&query).expect("lookup");
        assert_eq!(
            found_in(&matches),
            vec![Found::partial("apple", SHA256_OF_APPLE)],
            "{query}"
        );
    }
}

/// LM hashes each half of a password separately and the index stores the first, so
/// every word sharing a password's first seven characters, case-insensitively, shares
/// its first eight bytes. When the password itself is not in the dictionary, those near
/// misses crack its first half. This is what the near-miss rule is kept for.
#[test]
fn an_lm_hash_is_half_cracked_by_words_sharing_its_first_seven_characters() {
    // LM("PASSWORD") is the well-known e52cac67419a9a22 4a3b108f3fa6cb6d, and its first
    // half is the hash of "PASSWOR".
    const LM_HALF_OF_PASSWOR: &str = "e52cac67419a9a22";
    let not_in_the_dictionary = "PassWordXYZ";
    let sharing_the_first_seven = ["password1", "PASSWORDfoo", "Passwor"];
    let sharing_only_six = "passwo";
    let query = hex::encode(Lm.hash(not_in_the_dictionary.as_bytes()).expect("hash"));
    assert!(
        query.starts_with(LM_HALF_OF_PASSWOR),
        "test premise: LM({not_in_the_dictionary:?}) begins with the half of PASSWOR"
    );
    for word in sharing_the_first_seven {
        let digest = hex::encode(Lm.hash(word.as_bytes()).expect("hash"));
        assert!(
            digest.starts_with(LM_HALF_OF_PASSWOR) && digest != query,
            "test premise: LM({word:?}) is a near miss for the query"
        );
    }

    let (_wordlist, _index, table) = table_over(
        LM,
        &[
            "apple",
            sharing_the_first_seven[0],
            sharing_only_six,
            sharing_the_first_seven[1],
            sharing_the_first_seven[2],
        ],
    );
    let half_cracked = sorted(
        sharing_the_first_seven
            .iter()
            .map(|word| Found::partial(word, &hex::encode(Lm.hash(word.as_bytes()).expect("hash"))))
            .collect(),
    );

    let matches = table.lookup(&query).expect("lookup");
    assert_eq!(
        sorted(found_in(&matches)),
        half_cracked,
        "the whole LM hash"
    );

    // Someone holding only the first half gets the same answer: it is a prefix of each.
    let matches = table.lookup(LM_HALF_OF_PASSWOR).expect("lookup");
    assert_eq!(
        sorted(found_in(&matches)),
        half_cracked,
        "the first half alone"
    );
}

/// The other side of the near-miss rule: agreement must cover every byte the index
/// compares. A query that differs from the digest within its first eight bytes is a
/// miss, however much of the rest agrees.
#[test]
fn a_query_that_differs_within_the_first_8_bytes_is_a_miss() {
    let (_index, table) = fixture_table(SHA256);
    let four_bytes_with_last_byte_changed = format!("{}e3", &SHA256_OF_APPLE[..6]);
    let eight_bytes_with_last_byte_changed = format!("{}2a", &SHA256_OF_APPLE[..14]);
    let full_length_with_eighth_byte_changed =
        format!("{}2a{}", &SHA256_OF_APPLE[..14], &SHA256_OF_APPLE[16..]);

    for query in [
        four_bytes_with_last_byte_changed,
        eight_bytes_with_last_byte_changed,
        full_length_with_eighth_byte_changed,
    ] {
        let matches = table.lookup(&query).expect("lookup");
        assert_eq!(found_in(&matches), Vec::<Found>::new(), "{query}");
    }
}

/// Above the floor, an odd number of hex characters is still refused, rather than
/// matched as a prefix ending in half a byte.
#[test]
fn an_odd_length_query_is_refused() {
    let (_index, table) = fixture_table(SHA256);

    let Err(err) = table.lookup(&SHA256_OF_APPLE[..9]) else {
        panic!("a nine-hex-character query must be refused");
    };

    assert_eq!(format!("{err:#}"), "hash hex string has odd length");
}

/// One four-byte query, two genuine answers: the complete CRC-32 of one word and the
/// first four bytes of the SHA-256 of another. Both must come back.
///
/// The second word was made for this: CRC-32 is affine over GF(2), so the last four
/// bytes of a word can be solved for to give any CRC wanted. Its crc32b is the first
/// four bytes of SHA-256("apple"), and its own SHA-256 starts `f3ce8f90`.
#[test]
fn a_four_byte_query_is_looked_up_as_a_whole_digest_and_as_a_prefix() {
    use std::io::Write;

    let crc32b_twin_of_apple = "crc32b-collides-4-:9?C";
    let query = &SHA256_OF_APPLE[..8];
    assert_eq!(
        hex::encode(CRC32B.hash(crc32b_twin_of_apple.as_bytes()).expect("hash")),
        query,
        "test premise: the constructed word's crc32b is SHA-256(\"apple\")'s first four bytes"
    );

    let mut words = NamedTempFile::new().expect("temp file");
    writeln!(words, "apple\n{crc32b_twin_of_apple}").expect("write");
    words.flush().expect("flush");
    let sha256_index = build_sorted_index(&Sha256, words.path());
    let crc32b_index = build_sorted_index(CRC32B, words.path());

    let mut oracle = PreimageOracle::new();
    oracle
        .register("sha256", SHA256, sha256_index.path(), words.path())
        .expect("register sha256");
    oracle
        .register("crc32b", CRC32B, crc32b_index.path(), words.path())
        .expect("register crc32b");

    let results = oracle.crack(&[query], false).expect("crack");

    assert_eq!(results.len(), 1);
    assert_eq!(
        found_by_table(&results[0]),
        (
            vec![
                ("sha256", Found::partial("apple", SHA256_OF_APPLE)),
                ("crc32b", Found::full(crc32b_twin_of_apple, query)),
            ],
            2
        )
    );
}
