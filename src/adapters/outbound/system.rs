use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Utc};
use rand::Rng;
use uuid::Uuid;

use crate::application::ports::{Clock, IdGenerator};
use crate::domain::ids::{
    AvatarId, GroupId, InviteCode, MailActivityId, ManagedPersonId, PendingMemberId, PresentId,
    SessionId, SubgroupId, UserId,
};

/// Unambiguous uppercase alphanumeric alphabet (omits 0, O, 1, I) for human-friendly invite codes.
const INVITE_ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

#[derive(Debug, Default, Clone)]
pub struct UuidIdGenerator;

impl IdGenerator for UuidIdGenerator {
    fn next_user_id(&self) -> UserId {
        UserId::new(format!("usr_{}", Uuid::new_v4().simple()))
    }

    fn next_group_id(&self) -> GroupId {
        GroupId::new(format!("grp_{}", Uuid::new_v4().simple()))
    }

    fn next_present_id(&self) -> PresentId {
        PresentId::new(format!("prs_{}", Uuid::new_v4().simple()))
    }

    fn next_managed_person_id(&self) -> ManagedPersonId {
        ManagedPersonId::new(format!("mp_{}", Uuid::new_v4().simple()))
    }

    fn next_subgroup_id(&self) -> SubgroupId {
        SubgroupId::new(format!("sg_{}", Uuid::new_v4().simple()))
    }

    fn next_session_id(&self) -> SessionId {
        SessionId::new(self.next_secret_token())
    }

    fn next_invite_code(&self) -> InviteCode {
        let mut rng = rand::rng();
        let mut part = |len: usize| -> String {
            (0..len)
                .map(|_| {
                    let idx = rng.random_range(0..INVITE_ALPHABET.len());
                    INVITE_ALPHABET[idx] as char
                })
                .collect()
        };
        InviteCode::new(format!("GIFT-{}-{}", part(4), part(4)))
    }

    fn next_mail_activity_id(&self) -> MailActivityId {
        MailActivityId::new(format!("mlog_{}", Uuid::new_v4().simple()))
    }

    fn next_pending_member_id(&self) -> PendingMemberId {
        PendingMemberId::new(format!("pm_{}", Uuid::new_v4().simple()))
    }

    fn next_avatar_id(&self) -> AvatarId {
        AvatarId::new(format!("avt_{}", Uuid::new_v4().simple()))
    }

    fn next_secret_token(&self) -> String {
        let mut bytes = [0u8; 32];
        rand::rng().fill(&mut bytes);
        URL_SAFE_NO_PAD.encode(bytes)
    }
}

#[derive(Debug, Default, Clone)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> DateTime<Utc> {
        Utc::now()
    }
}
