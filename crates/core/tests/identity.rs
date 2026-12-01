//! Milestone 2 exit checks, through the facade the apps use: create an identity, confirm
//! the phrase, wipe the app's data, restore from the phrase, and get the same identity.

use sotto_core::types::*;
use sotto_core::{Core, CoreConfig, CoreError, KdfCost};

/// The cheapest cost the vault accepts, so the tests stay fast. The real default is
/// exercised by `default_cost_round_trips`.
const CHEAP: KdfCost = KdfCost {
    memory_kib: 8 * 1024,
    iterations: 1,
    lanes: 1,
};

fn core_in(dir: &std::path::Path) -> Core {
    let mut cfg = CoreConfig::new(dir, "Test laptop");
    cfg.kdf_cost = CHEAP;
    Core::new(cfg)
}

fn pass() -> DeviceProtection {
    DeviceProtection::Passphrase("correct horse battery".into())
}

/// Answers the quiz correctly.
fn answers(new: &NewIdentity) -> Vec<String> {
    new.confirm_positions
        .iter()
        .map(|p| new.recovery_phrase[usize::from(*p) - 1].clone())
        .collect()
}

async fn create_confirmed(core: &Core) -> NewIdentity {
    let new = core.create_identity(pass()).await.unwrap();
    core.confirm_recovery_phrase(answers(&new)).await.unwrap();
    new
}

#[tokio::test(flavor = "multi_thread")]
async fn wipe_restore_same_identity() {
    let dir = tempfile::tempdir().unwrap();
    let core = core_in(dir.path());
    assert_eq!(core.identity_state().await.unwrap(), IdentityState::None);

    let new = create_confirmed(&core).await;
    assert_eq!(
        core.identity_state().await.unwrap(),
        IdentityState::Unlocked
    );
    let before = core.profile().await.unwrap();
    let device_before = core.devices().await.unwrap().remove(0);
    assert_eq!(before.account, new.account);
    drop(core);

    // Wipe all app data.
    std::fs::remove_dir_all(dir.path()).unwrap();
    let core = core_in(dir.path());
    assert_eq!(core.identity_state().await.unwrap(), IdentityState::None);

    let restored = core
        .restore_identity(new.recovery_phrase.clone(), pass())
        .await
        .unwrap();
    assert_eq!(restored.account, before.account, "same account");
    assert_eq!(
        restored.safety_number, before.safety_number,
        "same safety number"
    );
    assert_eq!(restored.username, None);

    // A fresh device key, so a stolen old device's key is not resurrected.
    let device_after = core.devices().await.unwrap().remove(0);
    assert_ne!(device_after.id, device_before.id);
    assert_eq!(device_after.keystore, KeystoreKind::Passphrase);
    assert!(device_after.this_device);
}

#[tokio::test(flavor = "multi_thread")]
async fn nothing_is_saved_until_the_quiz_passes() {
    let dir = tempfile::tempdir().unwrap();
    let core = core_in(dir.path());
    let new = core.create_identity(pass()).await.unwrap();
    assert_eq!(new.recovery_phrase.len(), 24);
    assert_eq!(new.confirm_positions.len(), 3);
    assert!(new.confirm_positions.windows(2).all(|w| w[0] < w[1]));
    assert!(new.confirm_positions.iter().all(|p| (1..=24).contains(p)));
    assert!(!dir.path().join("identity.vault").exists());
    assert_eq!(core.identity_state().await.unwrap(), IdentityState::None);

    // Wrong word: refused, says which position, doesn't reveal the right word.
    let mut wrong = answers(&new);
    wrong[1] = "zzz".into();
    let err = core.confirm_recovery_phrase(wrong).await.unwrap_err();
    let msg = err.to_string();
    assert!(matches!(err, CoreError::InvalidInput { .. }));
    assert!(
        msg.contains(&format!("#{}", new.confirm_positions[1])),
        "{msg}"
    );
    assert!(!msg.contains(&answers(&new)[1]));
    assert!(!dir.path().join("identity.vault").exists());

    // Wrong count.
    assert!(core
        .confirm_recovery_phrase(vec!["one".into()])
        .await
        .is_err());

    // Right words, any case and spacing.
    let typed: Vec<String> = answers(&new)
        .iter()
        .map(|w| format!(" {} ", w.to_uppercase()))
        .collect();
    core.confirm_recovery_phrase(typed).await.unwrap();
    assert!(dir.path().join("identity.vault").exists());

    // The quiz can't be replayed.
    assert!(matches!(
        core.confirm_recovery_phrase(answers(&new)).await,
        Err(CoreError::InvalidState { .. })
    ));
}

#[tokio::test(flavor = "multi_thread")]
async fn lock_and_unlock() {
    let dir = tempfile::tempdir().unwrap();
    let core = core_in(dir.path());
    let new = create_confirmed(&core).await;

    core.lock().await.unwrap();
    assert_eq!(core.identity_state().await.unwrap(), IdentityState::Locked);
    assert!(matches!(
        core.profile().await,
        Err(CoreError::InvalidState { .. })
    ));
    assert_eq!(
        core.unlock("not the passphrase".into()).await.unwrap_err(),
        CoreError::WrongPassphrase
    );
    let p = core.unlock("correct horse battery".into()).await.unwrap();
    assert_eq!(p.account, new.account);
    assert_eq!(
        core.identity_state().await.unwrap(),
        IdentityState::Unlocked
    );

    // A new process (app restart) finds the identity locked and unlocks it.
    drop(core);
    let core = core_in(dir.path());
    assert_eq!(core.identity_state().await.unwrap(), IdentityState::Locked);
    let p = core.unlock("correct horse battery".into()).await.unwrap();
    assert_eq!(p.account, new.account);
}

#[tokio::test(flavor = "multi_thread")]
async fn one_identity_per_device() {
    let dir = tempfile::tempdir().unwrap();
    let core = core_in(dir.path());
    let new = create_confirmed(&core).await;

    assert!(matches!(
        core.create_identity(pass()).await,
        Err(CoreError::InvalidState { .. })
    ));
    core.lock().await.unwrap();
    assert!(matches!(
        core.restore_identity(new.recovery_phrase.clone(), pass())
            .await,
        Err(CoreError::InvalidState { .. })
    ));

    // Forgot the passphrase: remove while locked, then restore from the phrase.
    core.remove_identity().await.unwrap();
    assert_eq!(core.identity_state().await.unwrap(), IdentityState::None);
    let p = core
        .restore_identity(
            new.recovery_phrase.clone(),
            DeviceProtection::Passphrase("a brand new passphrase".into()),
        )
        .await
        .unwrap();
    assert_eq!(p.account, new.account);
}

#[tokio::test(flavor = "multi_thread")]
async fn two_instances_on_one_data_dir_cannot_overwrite_each_other() {
    let dir = tempfile::tempdir().unwrap();
    let a = core_in(dir.path());
    let b = core_in(dir.path());
    let new_a = a.create_identity(pass()).await.unwrap();
    let new_b = b.create_identity(pass()).await.unwrap();
    a.confirm_recovery_phrase(answers(&new_a)).await.unwrap();
    assert!(matches!(
        b.confirm_recovery_phrase(answers(&new_b)).await,
        Err(CoreError::InvalidState { .. })
    ));
    // While the first is unlocked, nobody else can open the same local database.
    let c = core_in(dir.path());
    assert!(matches!(
        c.unlock("correct horse battery".into()).await,
        Err(CoreError::InvalidState { .. })
    ));
    // ...or delete it out from under the first.
    assert!(matches!(
        c.remove_identity().await,
        Err(CoreError::InvalidState { .. })
    ));
    // Once it locks, the first identity is still the one on disk.
    a.lock().await.unwrap();
    let p = c.unlock("correct horse battery".into()).await.unwrap();
    assert_eq!(p.account, new_a.account);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cancelled_confirm_cannot_resurrect_a_removed_identity() {
    use std::future::Future;
    use std::task::Poll;

    let dir = tempfile::tempdir().unwrap();
    let core = core_in(dir.path());
    let new = core.create_identity(pass()).await.unwrap();

    // Start confirming, let it reach the disk write, then abandon it.
    let mut confirm = Box::pin(core.confirm_recovery_phrase(answers(&new)));
    std::future::poll_fn(|cx| {
        let _ = confirm.as_mut().poll(cx);
        Poll::Ready(())
    })
    .await;
    drop(confirm);

    // Removal waits for the abandoned write instead of racing it.
    core.remove_identity().await.unwrap();
    // Give an abandoned write (if removal hadn't waited for it) time to land.
    std::thread::sleep(std::time::Duration::from_millis(500));
    assert!(!dir.path().join("identity.vault").exists());
    assert_eq!(core.identity_state().await.unwrap(), IdentityState::None);
}

#[tokio::test(flavor = "multi_thread")]
async fn rejects_weak_passphrases_and_bad_phrases() {
    let dir = tempfile::tempdir().unwrap();
    let core = core_in(dir.path());
    assert!(matches!(
        core.create_identity(DeviceProtection::Passphrase("short".into()))
            .await,
        Err(CoreError::InvalidInput { .. })
    ));

    let mut words = core.create_identity(pass()).await.unwrap().recovery_phrase;
    words.truncate(12);
    let err = core.restore_identity(words, pass()).await.unwrap_err();
    assert!(err.to_string().contains("24 words"), "{err}");
}

#[tokio::test(flavor = "multi_thread")]
async fn locked_and_empty_devices_say_why() {
    let dir = tempfile::tempdir().unwrap();
    let core = core_in(dir.path());
    let err = core.profile().await.unwrap_err();
    assert!(err.to_string().contains("no identity"), "{err}");
    assert!(core.devices().await.is_err());
    assert!(matches!(
        core.unlock("whatever passphrase".into()).await,
        Err(CoreError::InvalidState { .. })
    ));
}

#[tokio::test(flavor = "multi_thread")]
async fn default_cost_round_trips() {
    let dir = tempfile::tempdir().unwrap();
    let core = Core::new(CoreConfig::new(dir.path(), "Test laptop"));
    let new = create_confirmed(&core).await;
    core.lock().await.unwrap();
    let p = core.unlock("correct horse battery".into()).await.unwrap();
    assert_eq!(p.account, new.account);
}

#[test]
fn new_identity_debug_hides_the_phrase() {
    let new = NewIdentity {
        account: AccountId::new("a"),
        recovery_phrase: vec!["secretword".into(); 24],
        confirm_positions: vec![1, 2, 3],
    };
    assert!(!format!("{new:?}").contains("secretword"));
    assert!(!format!("{:?}", Passphrase::new("hunter22")).contains("hunter22"));
}
