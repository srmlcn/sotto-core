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
        Received::Joined {
            group: g,
            members,
            welcomed_by,
        } => {
            assert_eq!(g, group);
            assert_eq!(welcomed_by.account_key, alice.account);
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

fn kp_for(adder: &Person, who: &Person) -> VerifiedKeyPackage {
    let kp = who.client.new_key_packages(1).unwrap().remove(0);
    adder.client.verify_key_package(&kp, &who.account).unwrap()
}

fn accounts(p: &Person, group: &[u8]) -> Vec<RootPublicKey> {
    accounts_of(p.client.members(group).unwrap().iter())
}

/// `creator` makes a group with `others`; everyone joins.
fn group_of(creator: &Person, others: &[&Person]) -> Vec<u8> {
    let kps: Vec<_> = others.iter().map(|o| kp_for(creator, o)).collect();
    let (group, welcome) = creator.client.create_multi_group(&kps).unwrap();
    assert!(is_group(&group));
    for o in others {
        let Received::Joined { welcomed_by, .. } = o.client.receive(&welcome).unwrap() else {
            panic!()
        };
        assert_eq!(welcomed_by.account_key, creator.account);
    }
    group
}

/// Sends a commit to everyone else, as the server would after accepting it.
fn deliver(commit: &Commit, from: &Person, to: &[&Person]) -> Vec<Received> {
    from.client.merge_pending(&commit.group).unwrap();
    to.iter()
        .map(|p| p.client.receive(&commit.commit).unwrap())
        .collect()
}

#[test]
fn any_member_adds_people_and_everyone_sees_them() {
    let (alice, bob, carol, dave) = (person(), person(), person(), person());
    let group = group_of(&alice, &[&bob, &carol]);
    // Bob (not the creator) invites Dave.
    let c = bob
        .client
        .add_members(&group, &[kp_for(&bob, &dave)])
        .unwrap();
    let got = deliver(&c, &bob, &[&alice, &carol]);
    for r in got {
        let Received::Changed {
            added,
            by,
            still_member,
            ..
        } = r
        else {
            panic!()
        };
        assert!(still_member);
        assert_eq!(by.account_key, bob.account);
        assert_eq!(added[0].account_key, dave.account);
    }
    let Received::Joined { welcomed_by, .. } =
        dave.client.receive(c.welcome.as_ref().unwrap()).unwrap()
    else {
        panic!()
    };
    assert_eq!(welcomed_by.account_key, bob.account);
    let ct = dave.client.encrypt(&group, b"hi all").unwrap();
    for p in [&alice, &bob, &carol] {
        let Received::Application { plaintext, .. } = p.client.receive(&ct).unwrap() else {
            panic!()
        };
        assert_eq!(plaintext, b"hi all");
    }
    assert_eq!(accounts(&alice, &group).len(), 4);
}

#[test]
fn groups_stop_at_ten_people() {
    let people: Vec<Person> = (0..11).map(|_| person()).collect();
    let refs: Vec<&Person> = people[1..10].iter().collect();
    let group = group_of(&people[0], &refs);
    assert_eq!(accounts(&people[0], &group).len(), 10);
    // Locally refused...
    let err = people[1]
        .client
        .add_members(&group, &[kp_for(&people[1], &people[10])])
        .unwrap_err();
    assert!(err.to_string().contains("at most 10"), "{err}");
    // ...and refused by everyone else if a member forces it through.
    let kp = kp_for(&people[1], &people[10]).key_package;
    let mut g = people[1].client.load(&GroupId::from_slice(&group)).unwrap();
    let (commit, _, _) = g
        .add_members(
            &people[1].client.provider,
            &people[1].client.signer(),
            &[kp],
        )
        .unwrap();
    let commit = commit.tls_serialize_detached().unwrap();
    assert!(people[0].client.receive(&commit).is_err());
    assert_eq!(accounts(&people[0], &group).len(), 10);
    // Creating an 11-person group is refused too.
    let kps: Vec<_> = people[1..].iter().map(|p| kp_for(&people[0], p)).collect();
    assert!(people[0].client.create_multi_group(&kps).is_err());
}

#[test]
fn members_leave_but_cannot_remove_others() {
    let (alice, bob, carol) = (person(), person(), person());
    let group = group_of(&alice, &[&bob, &carol]);

    // Alice tries to remove Bob: by proposal, and inline in a commit.
    let bob_leaf = alice
        .client
        .load(&GroupId::from_slice(&group))
        .unwrap()
        .members()
        .find(|m| {
            certificate_of(&m.credential, &m.signature_key)
                .unwrap()
                .account_key
                == bob.account
        })
        .unwrap()
        .index;
    {
        let mut g = alice.client.load(&GroupId::from_slice(&group)).unwrap();
        let (p, _) = g
            .propose_remove_member(&alice.client.provider, &alice.client.signer(), bob_leaf)
            .unwrap();
        assert!(carol
            .client
            .receive(&p.tls_serialize_detached().unwrap())
            .is_err());
        g.clear_pending_proposals(alice.client.provider.storage())
            .unwrap();
        let (c, _, _) = g
            .remove_members(&alice.client.provider, &alice.client.signer(), &[bob_leaf])
            .unwrap();
        assert!(carol
            .client
            .receive(&c.tls_serialize_detached().unwrap())
            .is_err());
        g.clear_pending_commit(alice.client.provider.storage())
            .unwrap();
    }
    assert_eq!(accounts(&carol, &group).len(), 3);

    // Bob leaves: he proposes, Carol commits.
    let proposals = bob.client.propose_leave(&group).unwrap();
    assert!(bob.client.leave_pending(&group));
    for p in &proposals {
        assert!(matches!(
            alice.client.receive(p).unwrap(),
            Received::Proposal { .. }
        ));
        assert!(matches!(
            carol.client.receive(p).unwrap(),
            Received::Proposal { .. }
        ));
    }
    // Bob can't commit his own removal.
    assert!(bob.client.commit_pending(&group).unwrap().is_none());
    let c = carol.client.commit_pending(&group).unwrap().unwrap();
    // Alice would commit it too, but Carol's reached the server first.
    let mine = alice.client.commit_pending(&group).unwrap().unwrap();
    assert_ne!(mine.commit, c.commit);
    alice.client.clear_pending(&group).unwrap();
    carol.client.merge_pending(&group).unwrap();
    let Received::Changed {
        removed,
        still_member,
        ..
    } = alice.client.receive(&c.commit).unwrap()
    else {
        panic!()
    };
    assert!(still_member);
    assert_eq!(removed[0].account_key, bob.account);
    let Received::Changed { still_member, .. } = bob.client.receive(&c.commit).unwrap() else {
        panic!()
    };
    assert!(!still_member);
    assert!(!bob.client.is_member(&group));
    assert_eq!(accounts(&alice, &group), vec![alice.account, carol.account]);
    // Bob no longer reads the group.
    let ct = alice.client.encrypt(&group, b"after bob").unwrap();
    assert!(bob.client.receive(&ct).is_err());
    assert!(carol.client.receive(&ct).is_ok());
    bob.client.forget(&group).unwrap();
}

/// `who` proposes leaving; everyone in `others` stores the proposals.
fn propose_leave(who: &Person, group: &[u8], others: &[&Person]) {
    for p in who.client.propose_leave(group).unwrap() {
        for o in others {
            assert!(matches!(
                o.client.receive(&p).unwrap(),
                Received::Proposal { .. }
            ));
        }
    }
}

#[test]
fn a_leave_and_an_add_share_a_commit_and_the_leavers_last_words_keep_their_name() {
    let (alice, bob, carol, dave) = (person(), person(), person(), person());
    let group = group_of(&alice, &[&bob, &carol]);
    let late = carol.client.encrypt(&group, b"bye all").unwrap();
    propose_leave(&carol, &group, &[&alice, &bob]);
    // Alice's add also commits Carol's leave; Dave may take Carol's freed leaf.
    let c = alice
        .client
        .add_members(&group, &[kp_for(&alice, &dave)])
        .unwrap();
    let got = deliver(&c, &alice, &[&bob]);
    let Received::Changed { added, removed, .. } = &got[0] else {
        panic!()
    };
    assert_eq!(added[0].account_key, dave.account);
    assert_eq!(removed[0].account_key, carol.account);
    // Carol's message from before she left is still hers, not whoever has her leaf now.
    let Received::Application {
        sender, plaintext, ..
    } = bob.client.receive(&late).unwrap()
    else {
        panic!()
    };
    assert_eq!(plaintext, b"bye all");
    assert_eq!(sender.account_key, carol.account);
}

#[test]
fn the_cap_counts_leaves_by_their_real_place_in_the_tree() {
    let people: Vec<Person> = (0..12).map(|_| person()).collect();
    let refs: Vec<&Person> = people[1..10].iter().collect();
    let group = group_of(&people[0], &refs);
    // people[1] leaves, leaving a hole at leaf 1.
    let others: Vec<&Person> = people[0..10]
        .iter()
        .filter(|p| p.account != people[1].account)
        .collect();
    propose_leave(&people[1], &group, &others);
    let c = people[0].client.commit_pending(&group).unwrap().unwrap();
    deliver(&c, &people[0], &others[1..]);
    // people[9] (leaf 9) proposes leaving; two newcomers make ten again.
    let others: Vec<&Person> = others
        .into_iter()
        .filter(|p| p.account != people[9].account)
        .collect();
    propose_leave(&people[9], &group, &others);
    let c = people[0]
        .client
        .add_members(
            &group,
            &[
                kp_for(&people[0], &people[10]),
                kp_for(&people[0], &people[11]),
            ],
        )
        .unwrap();
    deliver(&c, &people[0], &others[1..]);
    assert_eq!(accounts(&people[2], &group).len(), 10);
}

#[test]
fn a_message_sent_just_before_a_change_still_decrypts() {
    let (alice, bob, carol, dave) = (person(), person(), person(), person());
    let group = group_of(&alice, &[&bob, &carol]);
    let late = carol
        .client
        .encrypt(&group, b"sent in the old epoch")
        .unwrap();
    let c = bob
        .client
        .add_members(&group, &[kp_for(&bob, &dave)])
        .unwrap();
    deliver(&c, &bob, &[&alice, &carol]);
    let Received::Application { plaintext, .. } = alice.client.receive(&late).unwrap() else {
        panic!()
    };
    assert_eq!(plaintext, b"sent in the old epoch");
}

#[test]
fn a_dm_refuses_a_second_person_and_is_not_a_group() {
    let (alice, bob, carol) = (person(), person(), person());
    let group = dm(&alice, &bob);
    assert!(!is_group(&group));
    assert!(alice
        .client
        .add_members(&group, &[kp_for(&alice, &carol)])
        .is_err());
    assert!(alice.client.propose_leave(&group).is_err());
    // A DM is with exactly one other person.
    assert!(alice
        .client
        .create_group(&[kp_for(&alice, &bob), kp_for(&alice, &carol)])
        .is_err());
}

#[test]
fn the_next_epoch_key_is_for_the_members_who_stay() {
    let (alice, bob, carol, dave) = (person(), person(), person(), person());
    let group = group_of(&alice, &[&bob, &carol]);
    // Bob leaves; Carol's commit takes him out.
    propose_leave(&bob, &group, &[&alice, &carol]);
    let c = carol.client.commit_pending(&group).unwrap().unwrap();
    let (before, after) = carol.client.epoch_keys(&group).unwrap();
    assert_eq!((before.len(), after.len()), (32, 32));
    assert_ne!(before, after);
    deliver(&c, &carol, &[&alice, &bob]);
    assert!(!bob.client.is_member(&group));
    // Alice's next change shows the key Carol's commit announced. Bob never had it:
    // what he knew is the key from before.
    let c2 = alice
        .client
        .add_members(&group, &[kp_for(&alice, &dave)])
        .unwrap();
    let (now, _) = alice.client.epoch_keys(&group).unwrap();
    assert_eq!(now, after);
    assert_ne!(now, before);
    assert!(bob.client.epoch_keys(&group).is_err());
    alice.client.clear_pending(&c2.group).unwrap();
    // Without a change of its own waiting, a device has no keys to show.
    assert!(carol.client.epoch_keys(&group).is_err());
}
