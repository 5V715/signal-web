// SPDX-License-Identifier: AGPL-3.0-only

//! The emoji settings (signal-facts 6.14): Desktop's recent emoji (parents,
//! most recent first, at most 32: `state/ducks/emojis.dom.ts` L67-83,
//! `services/recentEmojisLoader.dom.ts` L10) and its default skin tone
//! (`emojiSkinToneDefault`, unset until chosen), in the vault as
//! `settings/emoji`, beside `settings/notify`.

use super::*;
use crate::model::{EmojiRecord, MAX_EMOJI_RECENTS, SkinTone};

const K_EMOJI: &str = "emoji";

fn raw(pool: &mut LocalPool, client: &C) -> Option<Vec<u8>> {
    let store = client.store().unwrap();
    pool.run_until(store.get_with(NS_SETTINGS, K_EMOJI, |b| Ok(b.to_vec())))
        .unwrap()
}

#[test]
fn recents_persist_in_vault() {
    let (mut pool, e) = env();
    let client = pool.run_until(e.create());
    // None stored: no tone chosen, no recents.
    let p = pool.run_until(client.get_emoji_prefs()).unwrap();
    assert_eq!((p.skin_tone, p.recents.len()), (None, 0));
    assert_eq!(raw(&mut pool, &client), None);

    e.backend.ops.borrow_mut().clear();
    let p = pool
        .run_until(client.use_emoji("\u{1F44D}\u{1F3FD}"))
        .unwrap();
    // A variant counts as its parent (Desktop's onUseEmoji: Emoji.getParent).
    assert_eq!(p.recents, vec!["\u{1F44D}".to_owned()]);
    let key = kept_key(&client, NS_SETTINGS, K_EMOJI);
    assert_eq!(
        *e.backend.ops.borrow(),
        vec![("put", key), ("flush", vec![])],
        "written, then committed"
    );
    // Most recent first, each once.
    pool.run_until(client.use_emoji("\u{2764}\u{FE0F}"))
        .unwrap();
    let p = pool.run_until(client.use_emoji("\u{1F44D}")).unwrap();
    assert_eq!(
        p.recents,
        vec!["\u{1F44D}".to_owned(), "\u{2764}\u{FE0F}".to_owned()]
    );
    // Not an emoji of the table: refused, nothing stored.
    for bad in ["\u{2764}", "lol", "", "\u{1F44D}\u{1F44D}", "\u{1F3FD}"] {
        assert!(pool.run_until(client.use_emoji(bad)).is_err(), "{bad:?}");
    }
    // The skin tone is kept beside the recents.
    let p = pool
        .run_until(client.set_emoji_skin_tone(SkinTone::Type3))
        .unwrap();
    assert_eq!(p.skin_tone, Some(SkinTone::Type3));
    assert_eq!(p.recents.len(), 2);
    // Bounded: the oldest falls off after 32.
    let many: Vec<&str> = crate::emoji::all_parents().take(40).collect();
    for m in &many {
        pool.run_until(client.use_emoji(m)).unwrap();
    }
    let p = pool.run_until(client.get_emoji_prefs()).unwrap();
    assert_eq!(p.recents.len(), MAX_EMOJI_RECENTS);
    assert_eq!(p.recents[0], many[39]);
    assert_eq!(p.recents[31], many[8]);
    assert_eq!(p.skin_tone, Some(SkinTone::Type3));

    // Locked: nothing can be read or set.
    pool.run_until(client.lock());
    assert!(pool.run_until(client.get_emoji_prefs()).is_err());
    assert!(pool.run_until(client.use_emoji("\u{1F44D}")).is_err());
    assert!(
        pool.run_until(client.set_emoji_skin_tone(SkinTone::None))
            .is_err()
    );
    // Stored in the vault: back after unlocking.
    let again = pool
        .run_until(Client::unlock(
            e.backend.clone(),
            e.factory.clone(),
            e.clock.clone(),
            PASS,
        ))
        .unwrap();
    let p = pool.run_until(again.get_emoji_prefs()).unwrap();
    assert_eq!(p.recents.len(), MAX_EMOJI_RECENTS);
    assert_eq!(p.recents[0], many[39]);
    assert_eq!(p.skin_tone, Some(SkinTone::Type3));
    let p = pool
        .run_until(again.set_emoji_skin_tone(SkinTone::None))
        .unwrap();
    assert_eq!(p.skin_tone, Some(SkinTone::None), "None is a choice too");
}

#[test]
fn the_emoji_record_is_strict() {
    let (mut pool, e) = env();
    let client = pool.run_until(e.create());
    pool.run_until(client.use_emoji("\u{1F44D}")).unwrap();
    // V1: tag, Option<SkinTone>, the list (length, then each string).
    assert_eq!(
        raw(&mut pool, &client),
        Some(vec![1, 0, 1, 4, 0xF0, 0x9F, 0x91, 0x8D])
    );
    pool.run_until(client.set_emoji_skin_tone(SkinTone::Type5))
        .unwrap();
    assert_eq!(
        raw(&mut pool, &client),
        Some(vec![1, 1, 5, 1, 4, 0xF0, 0x9F, 0x91, 0x8D])
    );
    let thumbs = [4u8, 0xF0, 0x9F, 0x91, 0x8D];
    let tone = |t: u8| [1u8, 1, t];
    let store = client.store().unwrap();
    let bad: Vec<Vec<u8>> = vec![
        vec![],
        vec![1],
        vec![2, 0, 0],
        vec![0, 0, 0],
        vec![1, 0, 0, 0],                              // trailing byte
        [&tone(6)[..], &[0]].concat(),                 // no such tone
        vec![1, 2, 0],                                 // not an Option
        [&[1u8, 0, 2][..], &thumbs, &thumbs].concat(), // twice
        vec![1, 0, 1, 0],                              // empty
        [&[1u8, 0, 1, 65][..], &[b'x'; 65]].concat(),  // too long
        vec![1, 0, 1, 2, 0xC3, 0x28],                  // not UTF-8
    ];
    for b in &bad {
        pool.run_until(store.put_encoded(NS_SETTINGS, K_EMOJI, b))
            .unwrap();
        assert!(pool.run_until(client.get_emoji_prefs()).is_err(), "{b:?}");
    }
    // A string that is no parent of the table (a variant, text, one a later table dropped) is
    // left out on read, so the record stays readable.
    let variant = [4u8 + 4, 0xF0, 0x9F, 0x91, 0x8D, 0xF0, 0x9F, 0x8F, 0xBD];
    let rec = [
        &[1u8, 1, 2, 3][..],
        &variant,
        &[3, b'l', b'o', b'l'],
        &thumbs,
    ]
    .concat();
    pool.run_until(store.put_encoded(NS_SETTINGS, K_EMOJI, &rec))
        .unwrap();
    let p = pool.run_until(client.get_emoji_prefs()).unwrap();
    assert_eq!(
        (p.skin_tone, p.recents),
        (Some(SkinTone::Type2), vec!["\u{1F44D}".to_owned()])
    );
    pool.run_until(store.put_encoded(NS_SETTINGS, K_EMOJI, &bad[0]))
        .unwrap();
    // A damaged record is never read as settings: the next write starts afresh.
    let p = pool.run_until(client.use_emoji("\u{1F525}")).unwrap();
    assert_eq!(
        (p.skin_tone, p.recents),
        (None, vec!["\u{1F525}".to_owned()])
    );
    pool.run_until(store.put_encoded(NS_SETTINGS, K_EMOJI, &[9]))
        .unwrap();
    let p = pool
        .run_until(client.set_emoji_skin_tone(SkinTone::Type1))
        .unwrap();
    assert_eq!((p.skin_tone, p.recents.len()), (Some(SkinTone::Type1), 0));
    // Too many: 33 parents.
    let r = EmojiRecord::V1 {
        skin_tone: None,
        recents: crate::emoji::all_parents()
            .take(MAX_EMOJI_RECENTS + 1)
            .map(str::to_owned)
            .collect(),
    };
    assert!(r.encode().is_err());
    let r = EmojiRecord::V1 {
        skin_tone: None,
        recents: vec!["\u{1F44D}\u{1F3FD}".to_owned()],
    };
    assert!(r.encode().is_err(), "a variant is never written");
    for t in [
        None,
        Some(SkinTone::None),
        Some(SkinTone::Type1),
        Some(SkinTone::Type5),
    ] {
        let r = EmojiRecord::V1 {
            skin_tone: t,
            recents: vec!["\u{1F525}".to_owned()],
        };
        assert_eq!(EmojiRecord::decode(&r.encode().unwrap()).unwrap(), r);
    }
    for (s, t) in [
        ("0", SkinTone::None),
        ("1", SkinTone::Type1),
        ("5", SkinTone::Type5),
    ] {
        assert_eq!(SkinTone::from_index(s.parse().unwrap()), Some(t));
    }
    assert_eq!(SkinTone::from_index(6), None);
}

#[test]
fn the_ui_sees_the_tone_index_and_the_parents() {
    let p = crate::client::EmojiPrefs {
        skin_tone: Some(SkinTone::Type2),
        recents: vec!["\u{1F44D}".to_owned(), "\u{2764}\u{FE0F}".to_owned()],
    };
    assert_eq!(
        p.to_json(),
        "{\"skinTone\":2,\"recents\":[\"\u{1F44D}\",\"\u{2764}\u{FE0F}\"]}"
    );
    assert_eq!(
        crate::client::EmojiPrefs::default().to_json(),
        "{\"skinTone\":null,\"recents\":[]}"
    );
}

#[test]
fn reset_data_wipes_the_emoji_settings() {
    let (mut pool, e) = env();
    let client = pool.run_until(e.create());
    pool.run_until(client.use_emoji("\u{1F525}")).unwrap();
    pool.run_until(client.set_emoji_skin_tone(SkinTone::Type4))
        .unwrap();
    let key = kept_key(&client, NS_SETTINGS, K_EMOJI);
    assert!(raw_has(&e, &key), "stored before the reset");
    pool.run_until(client.reset_data(crate::client::RESET_CONFIRM))
        .unwrap();
    assert!(!raw_has(&e, &key), "gone with the reset");
    // A new vault starts with none.
    let fresh = pool.run_until(e.create());
    let p = pool.run_until(fresh.get_emoji_prefs()).unwrap();
    assert_eq!((p.skin_tone, p.recents.len()), (None, 0));
}

#[test]
fn several_uses_and_a_tone_are_one_write() {
    // Review M6: the worker coalesces the uses of a short window (and the newest tone) into
    // one write; applied in order, as one use after the other would be.
    let (mut pool, e) = env();
    let client = pool.run_until(e.create());
    pool.run_until(client.use_emoji("\u{1F525}")).unwrap();
    e.backend.ops.borrow_mut().clear();
    let uses: Vec<String> = ["\u{1F44D}\u{1F3FD}", "\u{2764}\u{FE0F}"]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    let p = pool
        .run_until(client.update_emoji(&uses, Some(SkinTone::Type2)))
        .unwrap();
    assert_eq!(
        p.recents,
        vec![
            "\u{2764}\u{FE0F}".to_owned(),
            "\u{1F44D}".to_owned(),
            "\u{1F525}".to_owned()
        ]
    );
    assert_eq!(p.skin_tone, Some(SkinTone::Type2));
    let key = kept_key(&client, NS_SETTINGS, K_EMOJI);
    assert_eq!(
        *e.backend.ops.borrow(),
        vec![("put", key), ("flush", vec![])],
        "one write, one commit"
    );
    // One bad emoji: nothing stored. Too many, or nothing at all: refused.
    let bad = vec!["\u{1F600}".to_owned(), "lol".to_owned()];
    assert!(pool.run_until(client.update_emoji(&bad, None)).is_err());
    let p = pool.run_until(client.get_emoji_prefs()).unwrap();
    assert_eq!(p.recents.len(), 3);
    let many: Vec<String> = crate::emoji::all_parents()
        .take(MAX_EMOJI_RECENTS + 1)
        .map(str::to_owned)
        .collect();
    assert!(pool.run_until(client.update_emoji(&many, None)).is_err());
    assert!(pool.run_until(client.update_emoji(&[], None)).is_err());
    // A tone alone.
    let p = pool
        .run_until(client.update_emoji(&[], Some(SkinTone::Type5)))
        .unwrap();
    assert_eq!(p.skin_tone, Some(SkinTone::Type5));
}
