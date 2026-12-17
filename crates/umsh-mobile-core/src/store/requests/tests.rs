use std::collections::HashMap;

use rusqlite::Connection;

use crate::mobile_chat::{
    MobileChatDirection, MobileChatMutationKind, MobileChatMutationRecord, MobileChatPresence,
};

use super::super::chat_batch::{ChatBatchContext, ChatBatchEffects, MobileChatNotificationRecord};
use super::super::chat_test_support::*;
use super::super::{BASELINE, MIGRATIONS, MobileChatChangesRecord, MobilePeerUpsertRecord};
use super::*;

const STRANGER: &str = "stranger";

/// Store the messages at `now_ms`, as a session holding no group keys.
fn arrive_at(
    store: &MobileAppStore,
    now_ms: i64,
    mutations: Vec<MobileChatMutationRecord>,
) -> MobileChatChangesRecord {
    store
        .apply_chat_batch(
            &ChatBatchContext {
                owner_identity_id: OWNER,
                group_digests: &HashMap::new(),
                silent_tests_in: None,
                now_ms,
            },
            &ChatBatchEffects {
                mutations,
                ..ChatBatchEffects::default()
            },
        )
        .unwrap()
        .changes
}

fn arrive(
    store: &MobileAppStore,
    mutations: Vec<MobileChatMutationRecord>,
) -> MobileChatChangesRecord {
    arrive_at(store, NOW, mutations)
}

/// An inbound message the engine flagged to notify.
fn told(
    session_id: u64,
    handle: u32,
    address: &str,
    wire_id: u8,
    body: &str,
) -> MobileChatMutationRecord {
    MobileChatMutationRecord {
        notify: true,
        ..inbound(session_id, handle, address, wire_id, body)
    }
}

fn requests(store: &MobileAppStore) -> Vec<String> {
    store
        .message_requests(OWNER)
        .unwrap()
        .into_iter()
        .map(|request| request.conversation_address)
        .collect()
}

fn hear_advert(store: &MobileAppStore, address: &str) {
    store
        .upsert_peer(
            OWNER.into(),
            address.into(),
            MobilePeerUpsertRecord {
                advertised_name: Some("Heard".into()),
                ..MobilePeerUpsertRecord::default()
            },
        )
        .unwrap();
}

#[test]
fn an_advert_only_sender_s_message_is_a_request_told_of_once() {
    let (_directory, store) = open();
    hear_advert(&store, STRANGER);
    let changes = arrive(&store, vec![told(1, 1, STRANGER, 1, "hello")]);
    assert_eq!(
        changes.notifications,
        vec![MobileChatNotificationRecord::Requests { count: 1 }]
    );
    assert_eq!(changes.conversations, vec![STRANGER.to_owned()]);
    assert!(
        store
            .list_direct_conversations(OWNER.into())
            .unwrap()
            .is_empty()
    );
    let listed = store.message_requests(OWNER).unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].sender_address, STRANGER);
    assert_eq!(listed[0].unread_count, 1);
    assert_eq!(listed[0].last_message.as_ref().unwrap().body, "hello");

    // Its later messages are never told of; neither is the row pinned.
    let later = arrive(&store, vec![told(1, 2, STRANGER, 2, "again")]);
    assert!(later.notifications.is_empty());
    store.enforce_transient_retention(OWNER.into(), 0).unwrap();
    assert!(store.node(OWNER, STRANGER).unwrap().is_none());
    assert_eq!(requests(&store), [STRANGER]);
}

#[test]
fn new_requests_are_told_of_at_most_once_per_gap_across_keys() {
    let (_directory, store) = open();
    assert_eq!(
        arrive(&store, vec![told(1, 1, "minted-1", 1, "a")]).notifications,
        vec![MobileChatNotificationRecord::Requests { count: 1 }]
    );
    // Another key, inside the gap: kept, not told of.
    let quiet = arrive_at(&store, NOW + 60_000, vec![told(1, 2, "minted-2", 1, "b")]);
    assert!(quiet.notifications.is_empty());
    assert_eq!(requests(&store).len(), 2);
    // Past the gap, a new one is told of, counting every unread request.
    let next = arrive_at(
        &store,
        NOW + REQUEST_NOTIFY_GAP_MS,
        vec![told(1, 3, "minted-3", 1, "c")],
    );
    assert_eq!(
        next.notifications,
        vec![MobileChatNotificationRecord::Requests { count: 3 }]
    );
    // An old request speaking again past the gap is not new.
    let old = arrive_at(
        &store,
        NOW + 3 * REQUEST_NOTIFY_GAP_MS,
        vec![told(1, 4, "minted-1", 2, "d")],
    );
    assert!(old.notifications.is_empty());
}

#[test]
fn an_accepted_sender_s_message_opens_its_conversation_and_notifies() {
    let (_directory, store) = open();
    accept(&store, "friend");
    let changes = arrive(&store, vec![told(1, 1, "friend", 1, "hi")]);
    assert!(matches!(
        changes.notifications.as_slice(),
        [MobileChatNotificationRecord::Message { .. }]
    ));
    assert_eq!(
        store.list_direct_conversations(OWNER.into()).unwrap().len(),
        1
    );
    assert!(requests(&store).is_empty());
}

#[test]
fn a_message_to_oneself_is_never_a_request() {
    let (_directory, store) = open();
    arrive(&store, vec![told(1, 1, "alice-public", 1, "note to self")]);
    assert!(requests(&store).is_empty());
}

#[test]
fn a_group_unicast_message_is_judged_by_its_member() {
    let (_directory, store) = open();
    accept(&store, "friend");
    arrive(
        &store,
        vec![
            told(1, 1, "chd:beef:friend", 1, "from a friend"),
            told(1, 2, "chd:beef:stranger", 1, "from a stranger"),
        ],
    );
    let listed = store.message_requests(OWNER).unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].conversation_address, "chd:beef:stranger");
    assert_eq!(listed[0].sender_address, "stranger");
}

#[test]
fn accepting_keeps_the_transcript() {
    let (_directory, store) = open();
    arrive(&store, vec![told(1, 1, STRANGER, 1, "hello")]);
    store
        .upsert_peer(
            OWNER.into(),
            STRANGER.into(),
            MobilePeerUpsertRecord::default(),
        )
        .unwrap();
    store
        .ensure_direct_conversation(OWNER.into(), STRANGER.into(), NOW)
        .unwrap();
    assert!(requests(&store).is_empty());
    assert_eq!(transcript(&store, STRANGER).len(), 1);
    // Their next message lands in the conversation, and notifies.
    let changes = arrive(&store, vec![told(1, 2, STRANGER, 2, "thanks")]);
    assert!(matches!(
        changes.notifications.as_slice(),
        [MobileChatNotificationRecord::Message { .. }]
    ));
    assert_eq!(transcript(&store, STRANGER).len(), 2);
}

#[test]
fn a_deleted_request_does_not_come_back_through_an_edit() {
    let (_directory, store) = open();
    arrive(&store, vec![told(1, 1, STRANGER, 5, "hello")]);
    assert!(store.delete_message_request(OWNER, STRANGER).unwrap());
    assert!(requests(&store).is_empty());
    assert_eq!(
        scalar::<i64>(&store, "SELECT COUNT(*) FROM chat_message"),
        0
    );
    assert_eq!(
        scalar::<i64>(&store, "SELECT COUNT(*) FROM chat_applied_mutation"),
        0
    );
    let edit = MobileChatMutationRecord {
        original_handle: None,
        original_wire_id: Some(5),
        original_direction: Some(MobileChatDirection::Inbound),
        ..revision(
            MobileChatMutationKind::Edit,
            2,
            1,
            STRANGER,
            0,
            Some("hello again"),
        )
    };
    let changes = arrive(&store, vec![edit]);
    assert!(changes.notifications.is_empty());
    assert!(transcript(&store, STRANGER).is_empty());
    assert!(requests(&store).is_empty());
}

#[test]
fn a_deleted_request_does_not_come_back_through_its_gaps() {
    let (_directory, store) = open();
    let gap = MobileChatMutationRecord {
        presence: MobileChatPresence::GapIdle,
        notify: false,
        ..told(1, 1, STRANGER, 5, "")
    };
    arrive(&store, vec![gap, told(1, 2, STRANGER, 6, "hello")]);
    assert!(store.delete_message_request(OWNER, STRANGER).unwrap());
    let changes = arrive(
        &store,
        vec![MobileChatMutationRecord {
            kind: MobileChatMutationKind::Placeholder,
            presence: MobileChatPresence::Unavailable,
            conversation_address: None,
            direction: None,
            body: None,
            notify: false,
            revision: 9,
            ..told(1, 1, STRANGER, 5, "")
        }],
    );
    assert!(changes.is_empty(), "{changes:?}");
    assert!(transcript(&store, STRANGER).is_empty());
    assert!(requests(&store).is_empty());
}

#[test]
fn deleting_a_request_takes_its_checkpoint_and_keeps_others() {
    let (_directory, store) = open();
    accept(&store, "friend");
    arrive(
        &store,
        vec![told(1, 1, STRANGER, 1, "a"), told(1, 2, "friend", 1, "b")],
    );
    store
        .connection()
        .execute_batch(
            "INSERT INTO chat_stream_checkpoint VALUES ('alice', 'stranger', 1, 1, 1);
            INSERT INTO chat_stream_checkpoint VALUES ('alice', 'friend', 1, 1, 1);",
        )
        .unwrap();
    assert_eq!(
        store.delete_all_message_requests(OWNER).unwrap(),
        [STRANGER]
    );
    assert_eq!(
        scalar::<String>(
            &store,
            "SELECT group_concat(conversation_address) FROM chat_stream_checkpoint"
        ),
        "friend"
    );
    assert_eq!(transcript(&store, "friend").len(), 1);
}

#[test]
fn a_request_keeps_its_newest_messages() {
    let (_directory, store) = open();
    let messages = (0..25u32)
        .map(|handle| told(1, handle + 1, STRANGER, handle as u8, &format!("m{handle}")))
        .collect();
    let changes = arrive(&store, messages);
    let kept = transcript(&store, STRANGER);
    assert_eq!(kept.len() as i64, REQUEST_MESSAGES_KEPT);
    assert_eq!(kept.last().unwrap().body, "m24");
    // Nothing pruned is told of, and only the request itself is.
    assert_eq!(
        changes.notifications,
        vec![MobileChatNotificationRecord::Requests { count: 1 }]
    );
}

#[test]
fn too_many_requests_evict_the_least_recent_never_the_newest() {
    let (_directory, store) = open();
    for index in 0..=REQUEST_THREADS_KEPT as i64 {
        arrive_at(
            &store,
            NOW + index,
            vec![told(1, index as u32 + 1, &format!("k{index:02}"), 1, "hi")],
        );
    }
    let kept = requests(&store);
    assert_eq!(kept.len(), REQUEST_THREADS_KEPT);
    assert!(!kept.contains(&"k00".to_owned()));
    assert_eq!(kept[0], format!("k{REQUEST_THREADS_KEPT:02}"));
    assert!(transcript(&store, "k00").is_empty());

    // One request too large for the quota alone is still kept, being the
    // newest; the rest go.
    let big = "x".repeat(REQUEST_BYTES_KEPT as usize + 1);
    arrive_at(&store, NOW + 1_000, vec![told(2, 1, "big", 1, &big)]);
    assert_eq!(requests(&store), ["big"]);
}

#[test]
fn opening_sweeps_requests_to_the_quota() {
    let (directory, store) = open();
    for index in 0..40 {
        arrive_at(
            &store,
            NOW + index,
            vec![told(1, index as u32 + 1, &format!("k{index:02}"), 1, "hi")],
        );
    }
    // Over the quota as a build with none would leave it.
    store
        .connection()
        .execute_batch(
            "INSERT INTO message_request VALUES ('alice', 'extra-1', 'extra-1', 1, 0);
            INSERT INTO message_request VALUES ('alice', 'extra-2', 'extra-2', 2, 0);",
        )
        .unwrap();
    assert_eq!(requests(&store).len(), REQUEST_THREADS_KEPT + 2);
    drop(store);
    let path = directory
        .path()
        .join("application.sqlite")
        .display()
        .to_string();
    let store = MobileAppStore::open(path).unwrap();
    assert_eq!(requests(&store).len(), REQUEST_THREADS_KEPT);
    assert!(
        !requests(&store)
            .iter()
            .any(|address| address.starts_with("extra"))
    );
}

/// A database at v35, through the store's own ladder.
fn at_v35(path: &str) -> Connection {
    let connection = Connection::open(path).unwrap();
    connection.execute_batch(BASELINE).unwrap();
    for step in MIGRATIONS.iter().take_while(|step| step.version <= 35) {
        connection.execute_batch(step.sql).unwrap();
    }
    connection.pragma_update(None, "user_version", 35).unwrap();
    connection
}

#[test]
fn v36_sorts_what_v35_kept_into_conversations_and_requests() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory
        .path()
        .join("application.sqlite")
        .display()
        .to_string();
    {
        let connection = at_v35(&path);
        connection
            .execute_batch(
                "INSERT INTO local_identity (id, public_address, created_at_ms)
                    VALUES ('alice', 'alice-public', 1);
                INSERT INTO node (id, owner_identity_id, public_address, is_saved)
                    VALUES (1, 'alice', 'heard-only', 0),
                        (2, 'alice', 'answered', 0),
                        (3, 'alice', 'drafted', 0),
                        (4, 'alice', 'saved-later', 1),
                        (5, 'alice', 'friend', 1),
                        (6, 'alice', 'opened-empty', 0);
                INSERT INTO direct_conversation (id, owner_identity_id, node_id, draft_text,
                        created_at_ms, last_read_at_ms)
                    VALUES (1, 'alice', 1, '', 10, 15),
                        (2, 'alice', 2, '', 10, 0),
                        (3, 'alice', 3, 'hmm', 10, 0),
                        (4, 'alice', 6, '', 10, 0);
                INSERT INTO chat_message (owner_identity_id, session_id, handle,
                        conversation_address, direction, body, created_at_ms)
                    VALUES ('alice', 's', 1, 'heard-only', 0, 'hi', 12),
                        ('alice', 's', 2, 'heard-only', 0, 'hello?', 20),
                        ('alice', 's', 3, 'answered', 0, 'hi', 12),
                        ('alice', 's', 4, 'answered', 1, 'hey', 13),
                        ('alice', 's', 5, 'drafted', 0, 'hi', 12),
                        ('alice', 's', 6, 'saved-later', 0, 'remember me', 30),
                        ('alice', 's', 7, 'nobody', 0, 'spam', 40),
                        ('alice', 's', 8, 'nobody', 0, 'more spam', 41),
                        ('alice', 's', 9, 'chd:beef:nobody', 0, 'via group', 50),
                        ('alice', 's', 10, 'chd:beef:friend', 0, 'from a friend', 51),
                        ('alice', 's', 11, 'alice-public', 0, 'note to self', 52),
                        ('alice', 's', 12, 'ch:beef', 0, 'to all', 53);",
            )
            .unwrap();
    }
    let store = MobileAppStore::open(path).unwrap();
    assert_eq!(
        store.schema_version(),
        Ok(MIGRATIONS.last().unwrap().version)
    );

    let conversations: Vec<String> = store
        .list_direct_conversations(OWNER.into())
        .unwrap()
        .into_iter()
        .map(|conversation| conversation.node.public_address)
        .collect();
    let mut sorted = conversations.clone();
    sorted.sort();
    // Kept: taken part in, drafted, opened with nothing in it; opened: a
    // saved peer's orphans. Demoted: the one only heard from.
    assert_eq!(
        sorted,
        ["answered", "drafted", "opened-empty", "saved-later"]
    );
    let saved_later = store
        .list_direct_conversations(OWNER.into())
        .unwrap()
        .into_iter()
        .find(|conversation| conversation.node.public_address == "saved-later")
        .unwrap();
    assert_eq!(saved_later.created_at_ms, 30);
    assert_eq!(saved_later.unread_count, 1);

    let listed = store.message_requests(OWNER).unwrap();
    let by_address: HashMap<_, _> = listed
        .iter()
        .map(|request| (request.conversation_address.as_str(), request))
        .collect();
    let mut addresses: Vec<_> = by_address.keys().copied().collect();
    addresses.sort();
    assert_eq!(addresses, ["chd:beef:nobody", "heard-only", "nobody"]);
    // The demoted one is read as far as its conversation was.
    let demoted = by_address["heard-only"];
    assert_eq!(
        (demoted.first_seen_at_ms, demoted.last_read_at_ms),
        (12, 15)
    );
    assert_eq!(demoted.unread_count, 1);
    // Adopted orphans are read.
    assert_eq!(by_address["nobody"].unread_count, 0);
    assert_eq!(by_address["nobody"].first_seen_at_ms, 40);
    assert_eq!(by_address["chd:beef:nobody"].sender_address, "nobody");
    assert_eq!(by_address["chd:beef:nobody"].unread_count, 0);
    // Nothing adopted notifies.
    let notice: i64 = scalar(&store, "SELECT last_notified_at_ms FROM request_notice");
    assert!(notice > 1_700_000_000_000);
    // The demoted conversation no longer pins its row.
    store.enforce_transient_retention(OWNER.into(), 0).unwrap();
    assert!(store.node(OWNER, "heard-only").unwrap().is_none());
}
