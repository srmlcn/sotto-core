use super::*;

fn leaves(n: usize) -> Vec<Hash> {
    (0..n).map(|i| log_leaf_hash(&i.to_be_bytes())).collect()
}

/// RFC 6962 consistency proof, built here only to exercise the verifier.
fn proof(m: usize, l: &[Hash]) -> Vec<Hash> {
    fn sub(m: usize, l: &[Hash], complete: bool, out: &mut Vec<Hash>) {
        let n = l.len();
        if m == n {
            if !complete {
                out.push(log_root(l));
            }
            return;
        }
        let k = split(n);
        if m <= k {
            sub(m, &l[..k], complete, out);
            out.push(log_root(&l[k..]));
        } else {
            sub(m - k, &l[k..], false, out);
            out.push(log_root(&l[..k]));
        }
    }
    let mut out = Vec::new();
    if m > 0 && m < l.len() {
        sub(m, l, true, &mut out);
    }
    out
}

#[test]
fn consistency_proofs_verify_and_forks_do_not() {
    for n in 1..=33 {
        let all = leaves(n);
        for m in 1..=n {
            let p = proof(m, &all);
            assert!(verify_consistency(
                m as u64,
                n as u64,
                &log_root(&all[..m]),
                &log_root(&all),
                &p
            ));
            if m < n {
                let mut fork = all.clone();
                fork[m - 1] = log_leaf_hash(b"x");
                assert!(!verify_consistency(
                    m as u64,
                    n as u64,
                    &log_root(&all[..m]),
                    &log_root(&fork),
                    &proof(m, &fork)
                ));
            }
        }
    }
}

#[test]
fn known_answers_match_the_server() {
    // Same vectors as sotto-kt-log's merkle tests.
    assert_eq!(
        data_encoding::HEXLOWER.encode(&log_root(&[])),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        data_encoding::HEXLOWER.encode(&log_leaf_hash(b"")),
        "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d"
    );
}

#[test]
fn usernames_are_normalized_and_checked() {
    assert_eq!(normalize_username(" @Bob.Smith ").unwrap(), "bob.smith");
    assert_eq!(normalize_username("x_1").unwrap(), "x_1");
    for bad in [
        "ab", "@", "b b", "bob!", ".bob", "bob.", "b..b", "Sotto", "émile",
    ] {
        assert!(normalize_username(bad).is_err(), "{bad}");
    }
    assert!(normalize_username(&"a".repeat(33)).is_err());
}

#[test]
fn map_absence_and_presence() {
    let k = |i: u8| -> Hash { Sha256::digest([i]).into() };
    let mut leaves: Vec<(Hash, Hash)> = (0..20).map(|i| (k(i), k(100 + i))).collect();
    leaves.sort();
    let root = map_root(&leaves, 0);
    // Build a proof the way the server does.
    let prove = |key: &Hash| {
        let mut slice = leaves.as_slice();
        let mut sib = Vec::new();
        let mut d = 0;
        loop {
            match slice {
                [] => {
                    break wire::MapProof {
                        siblings: sib,
                        leaf: None,
                    }
                }
                [(lk, lv)] => {
                    break wire::MapProof {
                        siblings: sib,
                        leaf: Some(wire::ProofLeaf {
                            key: STANDARD.encode(lk),
                            value_hash: STANDARD.encode(lv),
                        }),
                    }
                }
                _ => {
                    let s = slice.partition_point(|(x, _)| !bit(x, d));
                    let (l, r) = slice.split_at(s);
                    if bit(key, d) {
                        sib.push(STANDARD.encode(map_root(l, d + 1)));
                        slice = r;
                    } else {
                        sib.push(STANDARD.encode(map_root(r, d + 1)));
                        slice = l;
                    }
                    d += 1;
                }
            }
        }
    };
    for i in 0..20 {
        assert!(verify_map(&root, &k(i), Some(&k(100 + i)), &prove(&k(i))).unwrap());
        assert!(!verify_map(&root, &k(i), None, &prove(&k(i))).unwrap());
    }
    for i in 20..40 {
        assert!(verify_map(&root, &k(i), None, &prove(&k(i))).unwrap());
    }
}

fn signed(key: &ed25519_dalek::SigningKey, l: &[Hash], map: Hash) -> wire::SignedHead {
    use ed25519_dalek::Signer;
    let root = log_root(l);
    let sig = key.sign(&head_message(l.len() as u64, &root, &map, 5));
    wire::SignedHead {
        tree_size: l.len() as u64,
        log_root: STANDARD.encode(root),
        map_root: STANDARD.encode(map),
        timestamp_ms: 5,
        signature: STANDARD.encode(sig.to_bytes()),
    }
}

#[test]
fn views_must_extend_what_was_seen_and_gossip_must_agree() {
    let key = ed25519_dalek::SigningKey::from_bytes(&[3; 32]);
    let log_key = STANDARD.encode(key.verifying_key().as_bytes());
    let all = leaves(9);
    let map = [7u8; 32];
    let view = |n: usize, since: usize| wire::View {
        log_key: log_key.clone(),
        head: signed(&key, &all[..n], map),
        consistency: proof(since, &all[..n])
            .iter()
            .map(|h| STANDARD.encode(h))
            .collect(),
    };
    // First contact trusts the key; later views must extend.
    let t5 = check_view(None, &view(5, 0)).unwrap();
    let t9 = check_view(Some(&t5), &view(9, 5)).unwrap();
    assert_eq!(
        check_view(Some(&t9), &view(5, 0)),
        Err(KtError::RolledBack { seen: 9, now: 5 })
    );
    let other = ed25519_dalek::SigningKey::from_bytes(&[4; 32]);
    let mut v = view(9, 9);
    v.log_key = STANDARD.encode(other.verifying_key().as_bytes());
    assert_eq!(check_view(Some(&t9), &v), Err(KtError::LogKeyChanged));
    let mut tampered = view(9, 5);
    tampered.head.tree_size = 8;
    assert_eq!(check_view(Some(&t5), &tampered), Err(KtError::BadSignature));

    // A contact's older head that is part of the same log checks out...
    let theirs = signed(&key, &all[..3], map);
    check_gossip(&t9, &theirs, &proof(3, &all)).unwrap();
    // ...a head from a forked log, signed with the same key, does not.
    let mut fork = all.clone();
    fork[1] = log_leaf_hash(b"swapped");
    let forked = signed(&key, &fork[..3], map);
    assert_eq!(
        check_gossip(&t9, &forked, &proof(3, &all)),
        Err(KtError::Forked)
    );
    // Same size, different root.
    assert_eq!(
        check_gossip(&t9, &signed(&key, &fork, map), &[]),
        Err(KtError::Forked)
    );
    // A head signed by someone else.
    assert_eq!(
        check_gossip(&t9, &signed(&other, &all[..3], map), &proof(3, &all)),
        Err(KtError::Forked)
    );
}
