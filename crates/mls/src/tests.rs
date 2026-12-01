use super::*;
use sotto_identity::RecoveryPhrase;

struct Person {
    account: RootPublicKey,
    client: Client,
}

fn person() -> Person {
    let root = RecoveryPhrase::generate().unwrap().root_key();
    let device = DeviceKey::generate().unwrap();
    let cert = root.certify(&device.public(), 1);
    Person {
        account: root.public(),
        client: Client::new(device, cert, Vec::new()),
    }
}

/// Alice starts a DM with Bob; returns the group ID after Bob joins.
fn dm(alice: &Person, bob: &Person) -> Vec<u8> {
    let kp = bob.client.new_key_packages(1).unwrap().remove(0);
    let verified = alice.client.verify_key_package(&kp, &bob.account).unwrap();
    assert_eq!(verified.certificate.account_key, bob.account);
    let (group, welcome) = alice.client.create_group(&[verified]).unwrap();
    match bob.client.receive(&welcome).unwrap() {
        Received::Joined { group: g, members } => {
            assert_eq!(g, group);
            let accounts: Vec<_> = members.iter().map(|c| c.account_key).collect();
            assert!(accounts.contains(&alice.account) && accounts.contains(&bob.account));
        }
        other => panic!("expected a join, got {other:?}"),
    }
    group
}

#[test]
fn two_devices_exchange_messages() {
    let (alice, bob) = (person(), person());
    let group = dm(&alice, &bob);

    let ct = alice.client.encrypt(&group, b"hello bob").unwrap();
    assert!(
        !ct.windows(9).any(|w| w == b"hello bob"),
        "plaintext leaked"
    );
    match bob.client.receive(&ct).unwrap() {
        Received::Application {
            sender, plaintext, ..
        } => {
            assert_eq!(plaintext, b"hello bob");
            assert_eq!(sender.account_key, alice.account);
        }
        other => panic!("{other:?}"),
    }

    let ct = bob.client.encrypt(&group, b"hi alice").unwrap();
    let Received::Application {
        plaintext, sender, ..
    } = alice.client.receive(&ct).unwrap()
    else {
        panic!()
    };
    assert_eq!(plaintext, b"hi alice");
    assert_eq!(sender.account_key, bob.account);

    // Replays are refused (the ratchet has moved on).
    assert!(alice.client.receive(&ct).is_err());
}

#[test]
fn key_packages_for_the_wrong_account_are_refused() {
    let (alice, bob, mallory) = (person(), person(), person());
    let kp = mallory.client.new_key_packages(1).unwrap().remove(0);
    let err = alice
        .client
        .verify_key_package(&kp, &bob.account)
        .unwrap_err();
    assert!(matches!(err, Error::Rejected(_)), "{err:?}");
    assert!(alice
        .client
        .verify_key_package(b"junk", &bob.account)
        .is_err());
}

#[test]
fn a_certificate_for_another_key_is_refused() {
    // Mallory takes Bob's genuine certificate and pairs it with her own device key.
    let bob = person();
    let mallory_device = DeviceKey::generate().unwrap();
    let mallory_key = mallory_device.public().to_uncompressed();
    let mut mallory = Client::new(mallory_device, bob.client.certificate().clone(), Vec::new());
    mallory.credential.signature_key = mallory_key.into();
    let kp = mallory.new_key_packages(1).unwrap().remove(0);
    let alice = person();
    let err = alice
        .client
        .verify_key_package(&kp, &bob.account)
        .unwrap_err();
    assert!(err.to_string().contains("different key"), "{err}");
}

#[test]
fn state_survives_a_restart() {
    let (alice, bob) = (person(), person());
    let group = dm(&alice, &bob);

    // Bob restarts: a new client from his saved state.
    let saved = bob.client.state();
    let Client {
        device_key,
        certificate,
        ..
    } = bob.client;
    let bob2 = Client::new(device_key, certificate, saved);

    let ct = alice.client.encrypt(&group, b"still there?").unwrap();
    let Received::Application { plaintext, .. } = bob2.receive(&ct).unwrap() else {
        panic!()
    };
    assert_eq!(plaintext, b"still there?");
    assert_eq!(bob2.members(&group).unwrap().len(), 2);
}

#[test]
fn a_key_package_works_once() {
    let (alice, bob, carol) = (person(), person(), person());
    let kp = bob.client.new_key_packages(1).unwrap().remove(0);
    let v1 = alice.client.verify_key_package(&kp, &bob.account).unwrap();
    let v2 = carol.client.verify_key_package(&kp, &bob.account).unwrap();
    let (_, w1) = alice.client.create_group(&[v1]).unwrap();
    let (_, w2) = carol.client.create_group(&[v2]).unwrap();
    bob.client.receive(&w1).unwrap();
    // The key package's secret was deleted when Bob used it.
    assert!(bob.client.receive(&w2).is_err());
}

#[test]
fn a_member_cannot_add_someone_to_a_dm() {
    let (alice, bob, mallory) = (person(), person(), person());
    let group = dm(&alice, &bob);

    // Bob (a valid member) commits an Add of Mallory's device.
    let kp = mallory.client.new_key_packages(1).unwrap().remove(0);
    let kp = bob
        .client
        .verify_key_package(&kp, &mallory.account)
        .unwrap()
        .key_package;
    let mut g = bob.client.load(&GroupId::from_slice(&group)).unwrap();
    let (commit, _welcome, _info) = g
        .add_members(&bob.client.provider, &bob.client.signer(), &[kp])
        .unwrap();
    let commit = commit.tls_serialize_detached().unwrap();

    assert!(alice.client.receive(&commit).is_err());
    let accounts: Vec<_> = alice
        .client
        .members(&group)
        .unwrap()
        .iter()
        .map(|c| c.account_key)
        .collect();
    assert_eq!(accounts.len(), 2);
    assert!(!accounts.contains(&mallory.account));
}
