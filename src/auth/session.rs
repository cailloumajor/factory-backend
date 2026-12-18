use std::time::Duration;

use serde::{Deserialize, Serialize};
use time::Timestamp;
use tower_sessions::session::Error as SessionError;
use tower_sessions::{Expiry, Session, SessionManagerLayer};
use tower_sessions_moka_store::MokaStore;
use tracing::warn;

/// Key for the user in the session.
const USER_KEY: &str = "user";

/// Lifetime of SSO sessions.
const SSO_SESSION_LIFETIME: Duration = Duration::from_mins(60);
/// Lifetime of badge sessions.
const BADGE_SESSION_LIFETIME: Duration = Duration::from_mins(15);
/// Inactivity duration after which a session expires, whatever its lifetime.
const SESSION_INACTIVITY_TIMEOUT: time::Duration = time::Duration::hours(8);

/// Whether the session cookie is restricted to HTTPS.
///
/// Only the `insecure-session-cookie` feature, meant for development, lifts
/// this restriction.
const SECURE_COOKIE: bool = !cfg!(feature = "insecure-session-cookie");

/// Build the session layer, storing sessions in memory.
pub(crate) fn session_layer() -> SessionManagerLayer<MokaStore> {
    if !SECURE_COOKIE {
        warn!(msg = "session cookie allowed over plain HTTP, for development only");
    }

    SessionManagerLayer::new(MokaStore::new(None))
        .with_expiry(Expiry::OnInactivity(SESSION_INACTIVITY_TIMEOUT))
        .with_always_save(true)
        .with_secure(SECURE_COOKIE)
}

/// Identity of a logged user, stored in session.
#[derive(Clone, Serialize, Deserialize)]
pub(super) struct SessionUser {
    pub(super) employee_id: String,
    pub(super) display_name: String,
    pub(super) auth_method: AuthMethod,
    #[serde(with = "timestamp_millis")]
    pub(super) logged_at: Timestamp,
}

impl SessionUser {
    /// Whether the session lifetime, depending on authentication method, is exceeded.
    pub(super) fn is_expired(&self, now: Timestamp) -> bool {
        let logged_for = now - self.logged_at;
        match self.auth_method {
            AuthMethod::Sso => logged_for > SSO_SESSION_LIFETIME,
            AuthMethod::Badge => logged_for > BADGE_SESSION_LIFETIME,
        }
    }
}

/// Authentication method.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) enum AuthMethod {
    /// Single sign-on with SPNEGO, from domain workstations.
    Sso,
    /// Personal badge, from line-side stations.
    Badge,
}

/// Get the user logged in the session, if any.
///
/// # Errors
///
/// Returns an error if the session store fails, or if the stored user does
/// not match [`SessionUser`] format.
pub(super) async fn logged_user(session: &Session) -> Result<Option<SessionUser>, SessionError> {
    session.get(USER_KEY).await
}

/// Log the user in the session.
///
/// The session ID is renewed before storing the user, so that an ID obtained
/// before authentication cannot be used afterwards (session fixation). Any
/// previously logged user is replaced.
///
/// # Errors
///
/// Returns an error if the session store fails.
pub(super) async fn login(session: &Session, user: &SessionUser) -> Result<(), SessionError> {
    session.cycle_id().await?;
    session.insert(USER_KEY, user).await?;
    Ok(())
}

/// Log the user out of the session.
///
/// All session data is cleared and the session is deleted from the store, so
/// that its ID cannot be reused. The session layer then removes the session
/// cookie from the browser, as the session is empty.
///
/// # Errors
///
/// Returns an error if the session store fails.
pub(super) async fn logout(session: &Session) -> Result<(), SessionError> {
    session.flush().await
}

/// Session representation of [`Timestamp`] as milliseconds since Unix epoch.
mod timestamp_millis {
    use serde::de::Error as _;
    use serde::{Deserialize, Deserializer, Serializer};
    use time::Timestamp;

    pub(super) fn serialize<S: Serializer>(
        ts: &Timestamp,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_i64(ts.as_milliseconds())
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Timestamp, D::Error> {
        Timestamp::from_milliseconds(i64::deserialize(deserializer)?).map_err(D::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use tower_sessions::MemoryStore;

    use super::*;

    /// The session cookie must stay restricted to HTTPS in production builds.
    #[cfg(not(feature = "insecure-session-cookie"))]
    #[tokio::test]
    async fn session_cookie_is_secure() {
        use axum::body::Body;
        use axum::http::Request;
        use axum::http::header::SET_COOKIE;
        use axum::{Router, routing};
        use tower::ServiceExt;

        async fn handler(session: Session) {
            session
                .insert("key", "value")
                .await
                .expect("inserting in session should not fail");
        }

        let req = Request::get("/")
            .body(Body::empty())
            .expect("building the request should not fail");

        let res = Router::new()
            .route("/", routing::get(handler))
            .layer(session_layer())
            .oneshot(req)
            .await
            .expect("handler should not fail");

        let cookie = res
            .headers()
            .get(SET_COOKIE)
            .expect("session cookie should be set")
            .to_str()
            .expect("cookie should be valid text");
        assert!(
            cookie.split(';').any(|attr| attr.trim() == "Secure"),
            "cookie should be secure: {cookie}"
        );
    }

    #[tokio::test]
    async fn logged_user_round_trip() {
        let session = Session::new(None, Arc::new(MemoryStore::default()), None);
        let logged_at =
            Timestamp::from_milliseconds(1_797_410_020_608).expect("timestamp should be valid");
        let user = SessionUser {
            employee_id: "12345".to_owned(),
            display_name: "John Doe".to_owned(),
            auth_method: AuthMethod::Sso,
            logged_at,
        };

        login(&session, &user).await.expect("login should not fail");
        let logged = logged_user(&session)
            .await
            .expect("reading session should not fail")
            .expect("user should be logged");

        assert_eq!(logged.employee_id, "12345");
        assert_eq!(logged.logged_at, logged_at);
    }

    #[tokio::test]
    async fn logout_removes_user() {
        let session = Session::new(None, Arc::new(MemoryStore::default()), None);
        let user = SessionUser {
            employee_id: "12345".to_owned(),
            display_name: "John Doe".to_owned(),
            auth_method: AuthMethod::Badge,
            logged_at: Timestamp::now(),
        };
        login(&session, &user).await.expect("login should not fail");

        logout(&session).await.expect("logout should not fail");

        let logged = logged_user(&session)
            .await
            .expect("reading session should not fail");
        assert!(logged.is_none(), "no user should be logged");
    }

    mod is_expired {
        use super::*;

        /// Fixed login time of test sessions.
        fn logged_at() -> Timestamp {
            Timestamp::from_milliseconds(1_797_410_020_608).expect("timestamp should be valid")
        }

        fn user(auth_method: AuthMethod) -> SessionUser {
            SessionUser {
                employee_id: "12345".to_owned(),
                display_name: "John Doe".to_owned(),
                auth_method,
                logged_at: logged_at(),
            }
        }

        /// One millisecond, the session timestamp precision.
        const TICK: Duration = Duration::from_millis(1);

        #[test]
        fn fresh_session_is_valid() {
            assert!(!user(AuthMethod::Sso).is_expired(logged_at()));
            assert!(!user(AuthMethod::Badge).is_expired(logged_at()));
        }

        #[test]
        fn sso_session_at_lifetime_is_valid() {
            let now = logged_at() + SSO_SESSION_LIFETIME;

            assert!(!user(AuthMethod::Sso).is_expired(now));
        }

        #[test]
        fn sso_session_past_lifetime_is_expired() {
            let now = logged_at() + SSO_SESSION_LIFETIME + TICK;

            assert!(user(AuthMethod::Sso).is_expired(now));
        }

        #[test]
        fn badge_session_at_lifetime_is_valid() {
            let now = logged_at() + BADGE_SESSION_LIFETIME;

            assert!(!user(AuthMethod::Badge).is_expired(now));
        }

        #[test]
        fn badge_session_past_lifetime_is_expired() {
            let now = logged_at() + BADGE_SESSION_LIFETIME + TICK;

            assert!(user(AuthMethod::Badge).is_expired(now));
        }

        #[test]
        fn badge_lifetime_applies_to_badge_sessions_only() {
            let now = logged_at() + BADGE_SESSION_LIFETIME + TICK;

            assert!(!user(AuthMethod::Sso).is_expired(now));
        }
    }
}

/// Session fixtures shared by the tests of the authentication module.
#[cfg(test)]
pub(super) mod test_fixtures {
    use serde_json::{Value, json};
    use time::Timestamp;
    use tower_sessions::cookie::time::{OffsetDateTime, SignedDuration};
    use tower_sessions::session::{Id, Record};
    use tower_sessions::{MemoryStore, SessionStore};

    use super::USER_KEY;

    /// Employee ID of the user stored in test sessions.
    pub(in crate::auth) const EMPLOYEE_ID: &str = "12345";

    /// Create a session storing provided user in provided store.
    pub(in crate::auth) async fn create_session(store: &MemoryStore, user: Value) -> Id {
        let mut record = Record {
            id: Id::default(),
            data: [(USER_KEY.into(), user)].into(),
            expiry_date: OffsetDateTime::now_utc() + SignedDuration::DAY,
        };
        store
            .create(&mut record)
            .await
            .expect("creating user record should not fail");
        record.id
    }

    /// Session data of the test user, logged in just now.
    pub(in crate::auth) fn session_user() -> Value {
        session_user_logged_at("badge", Timestamp::now())
    }

    /// Session data of the test user, logged in with provided method and time.
    pub(in crate::auth) fn session_user_logged_at(
        auth_method: &str,
        logged_at: Timestamp,
    ) -> Value {
        json!({
            "employee_id": EMPLOYEE_ID,
            "display_name": "John Doe",
            "auth_method": auth_method,
            "logged_at": logged_at.as_milliseconds(),
        })
    }
}
