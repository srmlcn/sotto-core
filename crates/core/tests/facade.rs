//! Milestone 1 exit checks: the registry is consistent, and every call into a stubbed
//! feature reports `NotImplemented` for the feature the registry says it belongs to.

use std::collections::HashSet;
use std::path::PathBuf;

use sotto_core::types::*;
use sotto_core::{Core, CoreConfig, CoreError, Feature, FeatureStatus, Result};

fn core() -> Core {
    Core::new(CoreConfig {
        data_dir: PathBuf::from("/nonexistent"),
    })
}

fn expect_stub<T: std::fmt::Debug>(res: Result<T>, feature: Feature, seen: &mut HashSet<Feature>) {
    match res {
        Err(CoreError::NotImplemented { feature: f, .. }) => {
            assert_eq!(f, feature, "call reported the wrong feature");
            assert_eq!(
                f.info().status,
                FeatureStatus::Stub,
                "{f} returns NotImplemented, so the registry must call it a Stub"
            );
            seen.insert(f);
        }
        other => panic!("expected NotImplemented for {feature}, got {other:?}"),
    }
}

#[tokio::test]
async fn every_stub_call_reports_its_feature() {
    use Feature as F;
    let c = core();
    let s = &mut HashSet::new();
    let conv = || ConversationId::new("c1");
    let acct = || AccountId::new("a1");
    let chan = || ChannelId::new("ch1");
    let comm = || CommunityId::new("co1");
    let words = || vec!["word".to_owned(); 24];

    expect_stub(c.trust_checks().await, F::KeyTransparency, s);

    expect_stub(c.identity_state().await, F::RecoveryPhrase, s);
    expect_stub(c.create_identity().await, F::RecoveryPhrase, s);
    expect_stub(
        c.confirm_recovery_phrase(words()).await,
        F::RecoveryPhrase,
        s,
    );
    expect_stub(c.restore_identity(words()).await, F::RecoveryPhrase, s);
    expect_stub(c.unlock().await, F::HardwareDeviceKeys, s);
    expect_stub(c.lock().await, F::HardwareDeviceKeys, s);
    expect_stub(c.profile().await, F::AnonymousAccount, s);
    expect_stub(
        c.set_username(Some("x".into())).await,
        F::AnonymousAccount,
        s,
    );

    expect_stub(c.devices().await, F::MultiDevice, s);
    expect_stub(c.start_device_link().await, F::MultiDevice, s);
    expect_stub(
        c.complete_device_link("123".into()).await,
        F::MultiDevice,
        s,
    );
    expect_stub(c.revoke_device(DeviceId::new("d")).await, F::MultiDevice, s);

    expect_stub(c.contacts().await, F::KeyTransparency, s);
    expect_stub(c.lookup_username("bob".into()).await, F::KeyTransparency, s);
    expect_stub(c.safety_number(acct()).await, F::KeyTransparency, s);
    expect_stub(c.mark_verified(acct()).await, F::KeyTransparency, s);

    expect_stub(c.conversations().await, F::DirectMessages, s);
    expect_stub(c.start_dm(acct()).await, F::DirectMessages, s);
    expect_stub(c.messages(conv(), None, 50).await, F::DirectMessages, s);
    expect_stub(c.send_text(conv(), "hi".into()).await, F::DirectMessages, s);

    expect_stub(
        c.react(MessageId::new("m"), "+1".into()).await,
        F::MessageExtras,
        s,
    );
    expect_stub(
        c.edit_message(MessageId::new("m"), "x".into()).await,
        F::MessageExtras,
        s,
    );
    expect_stub(
        c.delete_message(MessageId::new("m")).await,
        F::MessageExtras,
        s,
    );
    expect_stub(
        c.set_disappearing_timer(conv(), Some(60)).await,
        F::DisappearingMessages,
        s,
    );

    expect_stub(c.create_group("g".into(), vec![acct()]).await, F::Groups, s);
    expect_stub(c.group_members(conv()).await, F::Groups, s);
    expect_stub(c.add_member(conv(), acct()).await, F::Groups, s);
    expect_stub(c.remove_member(conv(), acct()).await, F::Groups, s);
    expect_stub(c.leave_group(conv()).await, F::Groups, s);

    expect_stub(c.communities().await, F::Communities, s);
    expect_stub(c.create_community("x".into()).await, F::Communities, s);
    expect_stub(c.join_community("inv".into()).await, F::Communities, s);
    expect_stub(c.channels(comm()).await, F::Communities, s);
    expect_stub(
        c.create_channel(comm(), "general".into(), ChannelKind::Text, false)
            .await,
        F::Communities,
        s,
    );
    expect_stub(
        c.channel_messages(chan(), None, 50).await,
        F::Communities,
        s,
    );
    expect_stub(
        c.send_channel_text(chan(), "hi".into()).await,
        F::Communities,
        s,
    );

    expect_stub(
        c.send_file(chan(), "/tmp/x".into()).await,
        F::EncryptedFiles,
        s,
    );
    expect_stub(c.transfers().await, F::EncryptedFiles, s);
    expect_stub(
        c.download_file(TransferId::new("t"), "/tmp/x".into()).await,
        F::EncryptedFiles,
        s,
    );
    expect_stub(
        c.pause_transfer(TransferId::new("t")).await,
        F::EncryptedFiles,
        s,
    );
    expect_stub(
        c.resume_transfer(TransferId::new("t")).await,
        F::EncryptedFiles,
        s,
    );

    expect_stub(c.start_call(conv(), true).await, F::Calls, s);
    expect_stub(c.join_voice_channel(chan()).await, F::VoiceChannels, s);
    expect_stub(c.set_muted(CallId::new("k"), true).await, F::Calls, s);
    expect_stub(c.leave_call(CallId::new("k")).await, F::Calls, s);

    expect_stub(
        c.start_stream(chan(), StreamSource::Screen, "Source".into())
            .await,
        F::Streaming,
        s,
    );
    expect_stub(c.live_streams(chan()).await, F::Streaming, s);
    expect_stub(
        c.watch_stream(StreamId::new("s"), None).await,
        F::Streaming,
        s,
    );
    expect_stub(c.stop_stream(StreamId::new("s")).await, F::Streaming, s);

    expect_stub(c.settings().await, F::LocalStorage, s);
    expect_stub(
        c.update_settings(Settings::default()).await,
        F::LocalStorage,
        s,
    );
    expect_stub(
        c.set_server_url("https://x".into()).await,
        F::SelfHosting,
        s,
    );
    expect_stub(
        c.export_history_backup("/tmp/b".into()).await,
        F::HistoryBackup,
        s,
    );
    expect_stub(
        c.import_history_backup("/tmp/b".into()).await,
        F::HistoryBackup,
        s,
    );

    // The other direction: every feature the registry calls a Stub must have a call
    // above that proves it. A Stub with no API surface should be NotStarted.
    let stubs: HashSet<Feature> = Feature::ALL
        .iter()
        .copied()
        .filter(|f| f.info().status == FeatureStatus::Stub)
        .collect();
    let missing: Vec<_> = stubs.difference(s).collect();
    assert!(
        missing.is_empty(),
        "Stub features with no stubbed call: {missing:?}"
    );
}

#[test]
fn registry_is_consistent() {
    let mut ids = HashSet::new();
    for f in Feature::ALL {
        let info = f.info();
        assert_eq!(info.id, *f);
        assert!(ids.insert(f.id()), "duplicate feature id {}", f.id());
        assert!(!info.name.is_empty() && !info.description.is_empty());
        // Round-trips through its stable string id.
        assert_eq!(Feature::try_from(f.id().to_owned()).unwrap(), *f);
    }
    assert_eq!(core().features().len(), Feature::ALL.len());

    // Milestone 1 delivers exactly the Project status screen.
    let working: Vec<_> = Feature::ALL
        .iter()
        .filter(|f| f.info().status >= FeatureStatus::Working)
        .collect();
    assert_eq!(working, vec![&Feature::ProjectStatus]);

    // Roadmap order: milestones never go backwards in the registry.
    let ms: Vec<u8> = Feature::ALL
        .iter()
        .filter_map(|f| f.info().milestone)
        .collect();
    assert!(
        ms.windows(2).all(|w| w[0] <= w[1]),
        "registry out of roadmap order: {ms:?}"
    );
}

#[test]
fn all_feature_variants_are_registered() {
    // Exhaustive match: adding a variant without registering it fails to compile here,
    // and forgetting it in ALL fails the assertion.
    for f in Feature::ALL {
        match f {
            Feature::ProjectStatus
            | Feature::RecoveryPhrase
            | Feature::HardwareDeviceKeys
            | Feature::AnonymousAccount
            | Feature::LocalStorage
            | Feature::KeyTransparency
            | Feature::DirectMessages
            | Feature::Groups
            | Feature::SealedSender
            | Feature::OfflineQueue
            | Feature::EncryptedFiles
            | Feature::ReproducibleBuilds
            | Feature::MultiDevice
            | Feature::Calls
            | Feature::Communities
            | Feature::VoiceChannels
            | Feature::Streaming
            | Feature::MessageExtras
            | Feature::DisappearingMessages
            | Feature::HistoryBackup
            | Feature::MobilePush
            | Feature::SelfHosting
            | Feature::TransparencyReport
            | Feature::RemoteAttestation
            | Feature::LargeCommunities => {}
        }
    }
    assert_eq!(Feature::ALL.len(), 25);
}

#[test]
fn not_implemented_serializes_for_uis() {
    let err = CoreError::not_implemented(Feature::DirectMessages, "send_text");
    let json = serde_json::to_value(&err).unwrap();
    assert_eq!(
        json,
        serde_json::json!({
            "kind": "notImplemented",
            "feature": "messaging.dm",
            "featureName": "Direct messages",
            "operation": "send_text",
            "milestone": 3
        })
    );
    assert_eq!(
        err.to_string(),
        "send_text is not implemented yet (Direct messages, milestone 3)"
    );
}

#[tokio::test]
async fn input_is_validated_before_the_stub() {
    let c = core();
    assert!(matches!(
        c.restore_identity(vec!["a".into(); 12]).await,
        Err(CoreError::InvalidInput { .. })
    ));
    assert!(matches!(
        c.send_text(ConversationId::new("c"), String::new()).await,
        Err(CoreError::InvalidInput { .. })
    ));
    assert!(matches!(
        c.send_file(ChannelId::new("c"), PathBuf::new()).await,
        Err(CoreError::InvalidInput { .. })
    ));
}

#[test]
fn recovery_phrase_is_redacted_in_debug() {
    let id = NewIdentity {
        account: AccountId::new("a"),
        recovery_phrase: vec!["secretword".into(); 24],
    };
    assert!(!format!("{id:?}").contains("secretword"));
}
