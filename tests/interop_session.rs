//! Launched by session_stock.py inside its private network and working directory.
mod common;

use common::wait_for_event;
use mumblers::{
    connection::JoinOutcome, ConnectionConfig, MumbleConnection, MumbleError, MumbleEvent,
};
use std::{fs, time::Duration};

const LIMIT: Duration = Duration::from_secs(10);

fn client(name: &str, password: Option<&str>) -> MumbleConnection {
    let mut cfg = ConnectionConfig::builder("127.0.0.1")
        .port(std::env::var("SESSION_PORT").unwrap().parse().unwrap())
        .trust_roots(vec![fs::read("server.der").unwrap().into()])
        .username(name);
    if let Some(password) = password {
        cfg = cfg.password(password);
    }
    MumbleConnection::new(cfg.build())
}

async fn login(name: &str) -> MumbleConnection {
    let mut peer = client(name, Some(&fs::read_to_string("password").unwrap()));
    peer.connect().await.unwrap();
    peer
}

async fn configured_session() {
    let rejected = format!("{:x}", rand::random::<u128>());
    for password in [None, Some(rejected.as_str())] {
        let result = client("Alice", password).connect().await;
        assert!(
            matches!(result, Err(MumbleError::Rejected { code: Some(4), .. })),
            "{result:?}"
        );
    }
    let mut bob = login("Bob").await;
    let bob_id = bob.state().await.session_id.unwrap();
    let mut events = bob.subscribe_events();
    let mut alice = login("Alice").await;
    let state = alice.state().await;
    let id = state.session_id.unwrap();
    assert_eq!(state.users.len(), 2);
    assert_eq!(state.users[&bob_id].name.as_deref(), Some("Bob"));
    assert_eq!(state.users[&id].name.as_deref(), Some("Alice"));
    assert_eq!(state.user_channel(id), Some(0));
    let (lobby, staff) = {
        let rooms = state.channels.lock().await;
        (
            rooms.find_by_name("Lobby").unwrap().channel_id,
            rooms.find_by_name("Staff").unwrap().channel_id,
        )
    };
    assert!(matches!(
        alice.submit_join(lobby).await.unwrap().wait(LIMIT).await,
        JoinOutcome::Observed
    ));
    wait_for_event(&mut events, LIMIT, |e| matches!(e, MumbleEvent::UserState(u) if u.session == Some(id) && u.channel_id == Some(lobby))).await.unwrap();
    let refusal = alice.submit_join(staff).await.unwrap().wait(LIMIT).await;
    assert!(
        matches!(&refusal, JoinOutcome::Refused(d) if d.channel_id == Some(staff) && d.permission == Some(4)),
        "{refusal:?}"
    );
    assert_eq!(alice.state().await.user_channel(id), Some(lobby));
    alice
        .send_private_message(bob_id, "hello Bob".into())
        .await
        .unwrap();
    wait_for_event(&mut events, LIMIT, |e| matches!(e, MumbleEvent::TextMessage(m) if m.actor == Some(id) && m.message == "hello Bob" && m.session == [bob_id])).await.unwrap();
    alice.close().await.unwrap();
    wait_for_event(
        &mut events,
        LIMIT,
        |e| matches!(e, MumbleEvent::UserRemove(r) if r.session == id),
    )
    .await
    .unwrap();
    assert!(!bob.state().await.users.contains_key(&id));
    alice.reconnect().await.unwrap();
    let fresh = alice.state().await;
    assert_eq!(fresh.users.len(), 2);
    assert_eq!(fresh.user_channel(fresh.session_id.unwrap()), Some(0));
    alice.close().await.unwrap();
    bob.close().await.unwrap();
}

#[tokio::test]
#[ignore = "requires isolated stock Murmur 1.5.939 via session_stock.py"]
async fn stock_murmur() {
    configured_session().await;
}

#[tokio::test]
#[ignore = "requires isolated mumblersd update via session_stock.py"]
async fn owner_configuration() {
    configured_session().await;
}

#[tokio::test]
#[ignore = "requires isolated Mumble desktop 1.5.939 via session_stock.py"]
async fn stock_desktop() {
    let mut witness = login("Witness").await;
    let state = witness.state().await;
    assert_eq!(state.users.len(), 1);
    let lobby = state
        .channels
        .lock()
        .await
        .find_by_name("Lobby")
        .unwrap()
        .channel_id;
    assert!(matches!(
        witness.submit_join(lobby).await.unwrap().wait(LIMIT).await,
        JoinOutcome::Observed
    ));
    let mut events = witness.subscribe_events();
    fs::write("ready", []).unwrap();
    for attempt in 0..2 {
        let MumbleEvent::UserState(user) = wait_for_event(
            &mut events,
            LIMIT,
            |e| matches!(e,MumbleEvent::UserState(u) if u.name.as_deref() == Some("Desktop")),
        )
        .await
        .unwrap() else {
            unreachable!()
        };
        let id = user.session.unwrap();
        assert_eq!(user.channel_id, Some(0));
        if attempt == 0 {
            wait_for_event(&mut events, LIMIT, |e| matches!(e,MumbleEvent::UserState(u) if u.session == Some(id) && u.channel_id == Some(lobby))).await.unwrap();
            witness
                .send_private_message(id, "proofFromWitness".into())
                .await
                .unwrap();
            wait_for_event(&mut events, LIMIT, |e| matches!(e,MumbleEvent::TextMessage(m) if m.actor == Some(id) && m.message == "proofFromDesktop" && m.session == [state.session_id.unwrap()])).await.unwrap();
            assert_eq!(witness.state().await.user_channel(id), Some(lobby));
        }
        fs::write(format!("joined{attempt}"), []).unwrap();
        wait_for_event(
            &mut events,
            LIMIT,
            |e| matches!(e,MumbleEvent::UserRemove(r) if r.session == id),
        )
        .await
        .unwrap();
        assert!(!witness.state().await.users.contains_key(&id));
        fs::write(format!("left{attempt}"), []).unwrap();
    }
    witness.close().await.unwrap();
}
