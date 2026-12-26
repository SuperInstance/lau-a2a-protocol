use lau_a2a_protocol::*;
use std::collections::HashMap;

fn card() -> AgentCard {
    let metadata: HashMap<String, String> = (0..20)
        .map(|i| (format!("k{i}"), format!("v{i}")))
        .collect();
    AgentCard {
        id: "a".into(),
        name: "A".into(),
        version: "1".into(),
        description: "d".into(),
        capabilities: vec![],
        protocols: vec![],
        endpoints: vec![],
        authentication: None,
        metadata,
    }
}

fn message() -> A2AMessage {
    A2AMessage {
        id: "1".into(),
        from: "a".into(),
        to: "b".into(),
        message_type: A2AMessageType::Advertise(card()),
        payload: A2APayload::Text("x".into()),
        metadata: card().metadata,
        timestamp: 100,
        ttl: Some(60),
        signature: None,
    }
}

#[test]
fn a_signature_survives_saving_and_loading() {
    let mut m = message();
    let _ = m.sign(b"key");
    for _ in 0..20 {
        let back: A2AMessage = serde_json::from_str(&serde_json::to_string(&m).unwrap()).unwrap();
        assert!(back.verify(b"key"));
    }
}

#[test]
fn every_field_is_covered_by_the_signature() {
    let mut signed = message();
    let _ = signed.sign(b"key");
    let edits: [fn(&mut A2AMessage); 6] = [
        |m| m.id.push('!'),
        |m| m.ttl = None,
        |m| m.timestamp += 1,
        |m| drop(m.metadata.insert("k0".into(), "other".into())),
        |m| m.payload = A2APayload::Text("y".into()),
        |m| m.to = "c".into(),
    ];
    for edit in edits {
        let mut m = signed.clone();
        edit(&mut m);
        assert!(!m.verify(b"key"), "{m:?}");
    }
    let mut a = message();
    (a.id, a.from) = ("x|y".into(), "z".into());
    let _ = a.sign(b"key");
    (a.id, a.from) = ("x".into(), "y|z".into());
    assert!(!a.verify(b"key"));
}

#[test]
fn an_empty_key_signs_and_verifies_nothing() {
    let mut m = message();
    let _ = m.sign(b"");
    assert!(!m.verify(b""));
}

#[test]
fn too_deep_payloads_are_not_signed() {
    let mut m = message();
    for _ in 0..100 {
        m.payload = A2APayload::MultiPart(vec![m.payload]);
    }
    let _ = m.sign(b"key");
    assert!(m.signature.is_none() && !m.verify(b"key"));
}

#[test]
fn subscribing_twice_delivers_once() {
    let mut r = A2ARouter::new();
    r.subscribe("a", &["t".into(), "t".into()]);
    r.subscribe("a", &["t".into()]);
    let mut m = message();
    m.to = "t".into();
    assert_eq!(r.route(&m), vec!["a".to_string()]);
}
