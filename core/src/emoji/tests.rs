use super::*;

#[test]
fn the_table_is_sorted_without_duplicates_and_parents_resolve() {
    assert!(PARENTS.windows(2).all(|w| w[0] < w[1]), "parents sorted");
    assert!(
        VARIANTS.windows(2).all(|w| w[0].0 < w[1].0),
        "variants sorted"
    );
    assert!(PARENTS.len() > 1800 && VARIANTS.len() > 2000);
    for (v, p) in VARIANTS {
        assert!(
            PARENTS.binary_search(p).is_ok(),
            "a variant's parent is a parent"
        );
        assert!(PARENTS.binary_search(v).is_err(), "no variant is a parent");
    }
}

#[test]
fn every_entry_fits_the_record_bounds() {
    // MAX_EMOJI_BYTES is a bound no entry reaches (facts 5.2); Desktop's own
    // bound on a stored emoji string is 20 UTF-16 code units.
    let mut longest = (0, 0);
    for e in all() {
        let (b, u) = (e.len(), e.encode_utf16().count());
        assert!(b <= crate::model::MAX_EMOJI_BYTES, "{b} bytes");
        assert!(u <= 20, "{u} UTF-16 units");
        longest = (longest.0.max(b), longest.1.max(u));
    }
    assert!(longest.0 > 20, "the table is not empty: {longest:?}");
}

#[test]
fn is_emoji_is_an_exact_match_of_the_fully_qualified_sequence() {
    assert!(!is_emoji("\u{2764}"), "a heart without its selector");
    assert!(is_emoji("\u{2764}\u{fe0f}"));
    assert!(is_emoji("\u{1f44d}") && is_emoji("\u{1f44d}\u{1f3fd}"));
    assert!(is_emoji("\u{1f602}") && is_emoji("\u{1f1e9}\u{1f1ea}"));
    // Nothing else: text, empty, two emoji, one with a stray character.
    for bad in [
        "",
        "lol",
        "a",
        "1",
        " ",
        "\u{1f44d}\u{1f44d}",
        "\u{1f44d} ",
        " \u{1f44d}",
        "\u{1f44d}\u{200d}",
        "\u{1f44d}\u{fe0f}\u{fe0f}",
        "\u{1f3fd}",
    ] {
        assert!(!is_emoji(bad), "{bad:?}");
    }
    // Bidi controls and combining marks, alone or on an emoji.
    for c in [
        '\u{202e}', '\u{202a}', '\u{2066}', '\u{200e}', '\u{200f}', '\u{061c}', '\u{0301}',
    ] {
        assert!(!is_emoji(&c.to_string()), "{c:?}");
        assert!(!is_emoji(&format!("\u{1f44d}{c}")), "{c:?} after");
        assert!(!is_emoji(&format!("{c}\u{1f44d}")), "{c:?} before");
    }
    assert!(!is_emoji(&"\u{1f44d}".repeat(300)));
    assert!(!is_emoji(&"x".repeat(300)));
}

#[test]
fn parent_maps_skin_tones_to_their_base_as_desktop() {
    assert_eq!(parent("\u{1f44d}\u{1f3fd}"), Some("\u{1f44d}"));
    assert_eq!(parent("\u{1f44d}"), Some("\u{1f44d}"));
    // The base of a text-style emoji is its fully qualified form.
    assert_eq!(parent("\u{270c}\u{1f3fb}"), Some("\u{270c}\u{fe0f}"));
    // Two-person variants (combined tones) point to the base too.
    assert_eq!(
        parent("\u{1faf1}\u{1f3fb}\u{200d}\u{1faf2}\u{1f3fc}"),
        Some("\u{1f91d}")
    );
    assert_eq!(parent("\u{2764}"), None);
    assert_eq!(parent("lol"), None);
}

#[test]
fn deprecated_family_emoji_stay_as_in_desktop() {
    // `isDeprecated` compares names with emoji strings, so it never drops
    // anything (generateEmojiData.mts L123-125, L181): man, boy.
    assert!(is_emoji("\u{1f468}\u{200d}\u{1f466}"));
}

/// Desktop's `EMOJI_EDGE_CASES` (`packages/emoji/src/Emoji.std.test.ts`
/// L27-163): (label, code points, is emoji, is parent), a variant being an
/// emoji that is not a parent. Also the UTF-16 length Desktop lists.
#[test]
fn desktops_edge_cases_are_classified_as_desktop_does() {
    let cases: [(&str, &str, bool, bool, usize); 15] = [
        ("BMP, no VS", "\u{2615}", true, true, 1),
        ("astral", "\u{1F600}", true, true, 2),
        ("text-default without VS16", "\u{263A}", false, false, 1),
        ("text-default with VS16", "\u{263A}\u{FE0F}", true, true, 2),
        ("fitzpatrick", "\u{1F44B}\u{1F3FB}", true, false, 4),
        (
            "ZWJ, no VS16",
            "\u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467}",
            true,
            true,
            8,
        ),
        (
            "ZWJ, VS16 mid-sequence",
            "\u{1F3F3}\u{FE0F}\u{200D}\u{1F308}",
            true,
            true,
            6,
        ),
        (
            "ZWJ, BMP base + VS16",
            "\u{2764}\u{FE0F}\u{200D}\u{1F525}",
            true,
            true,
            5,
        ),
        (
            "ZWJ, trailing VS16",
            "\u{1F3F4}\u{200D}\u{2620}\u{FE0F}",
            true,
            true,
            5,
        ),
        (
            "ZWJ with skin tone",
            "\u{1F468}\u{1F3FD}\u{200D}\u{1F4BB}",
            true,
            false,
            7,
        ),
        (
            "ZWJ, a tone on each person",
            "\u{1FAF1}\u{1F3FB}\u{200D}\u{1FAF2}\u{1F3FF}",
            true,
            false,
            9,
        ),
        ("keycap digit", "\u{31}\u{FE0F}\u{20E3}", true, true, 3),
        ("keycap #", "\u{23}\u{FE0F}\u{20E3}", true, true, 3),
        (
            "flag, regional indicators",
            "\u{1F1E8}\u{1F1E6}",
            true,
            true,
            4,
        ),
        (
            "flag, subdivision tags",
            "\u{1F3F4}\u{E0067}\u{E0062}\u{E0073}\u{E0063}\u{E0074}\u{E007F}",
            true,
            true,
            14,
        ),
    ];
    for (label, s, emoji, is_parent, units) in cases {
        assert_eq!(s.encode_utf16().count(), units, "{label}: code units");
        assert_eq!(is_emoji(s), emoji, "{label}: is_emoji");
        assert_eq!(parent(s) == Some(s), is_parent, "{label}: is parent");
        // A variant has a different parent; a non-emoji has none.
        assert_eq!(
            parent(s).is_some_and(|p| p != s),
            emoji && !is_parent,
            "{label}: is variant"
        );
    }
}
