//! SPNEGO (`Negotiate`) authentication middleware.
//!
//! The acceptor keytab is read from the `KRB5_KTNAME` environment variable.
//!
//! # Limitations
//!
//! - Only single round-trip exchanges are supported, i.e. Kerberos. Continuing an
//!   exchange would require keeping the GSSAPI context between requests (usually bound
//!   to the TCP connection), which this stateless middleware does not do. When the
//!   context is not complete after the first token, the client receives a bare
//!   `Negotiate` challenge, restarting the authentication instead of continuing it.
//! - As a consequence, NTLM is not supported, whether sent through SPNEGO or as a raw
//!   NTLMSSP token: it always needs several round-trips.
//! - No acceptor name is given when acquiring credentials: tickets for *any* principal
//!   of the keytab are accepted. The keytab must therefore be dedicated to this
//!   service, and only contain its `HTTP/<host>` principals.
//!
//! See `docs/spnego.md` for the deployment requirements.

use axum::extract::{Request, State};
use axum::http::header::WWW_AUTHENTICATE;
use axum::http::{HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::MethodRouter;
use axum_extra::headers::authorization::Credentials;
use axum_extra::headers::{Authorization, HeaderMapExt};
use axum_extra::response::InternalServerError;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use libgssapi::context::{SecurityContext, ServerCtx};
use libgssapi::credential::{Cred, CredUsage};
use libgssapi::error::Error as GssError;
use libgssapi::oid::{GSS_MECH_SPNEGO, OidSet};
use tracing::{instrument, warn};

/// Kerberos principal authenticated by the SPNEGO middleware (e.g. `jdoe@CORP.EXAMPLE`).
#[derive(Debug, Clone)]
pub(super) struct Principal(pub(super) String);

/// `Negotiate` credentials, wrapping a GSSAPI token.
struct Negotiate(Vec<u8>);

impl Credentials for Negotiate {
    const SCHEME: &'static str = "Negotiate";

    fn decode(value: &HeaderValue) -> Option<Self> {
        let encoded_token = value
            .as_bytes()
            .get(Self::SCHEME.len()..)
            .map(|b| b.trim_ascii())
            .filter(|b| !b.is_empty())?;

        B64.decode(encoded_token)
            .inspect_err(|err| {
                warn!(msg = "failed to decode negotiate token", %err);
            })
            .ok()
            .map(Self)
    }

    fn encode(&self) -> HeaderValue {
        let value = format!("{} {}", Self::SCHEME, B64.encode(&self.0));
        value
            .try_into()
            .expect("base64 should not be invalid header value")
    }
}

/// Successfully established security context.
struct Accepted {
    principal: String,
    /// Token for mutual authentication, to send back to the client.
    mutual_token: Option<Vec<u8>>,
}

/// Abstraction over a SPNEGO acceptor.
trait Acceptor {
    /// Run the acceptor side of a single-round SPNEGO exchange (blocking).
    ///
    /// Returns `Ok(None)` if the client requires more round-trips, which is not supported.
    fn accept(&self, token: &[u8]) -> Result<Option<Accepted>, GssError>;
}

/// GSS-API SPNEGO acceptor.
#[derive(Clone, Copy)]
struct GssApi;

impl Acceptor for GssApi {
    fn accept(&self, token: &[u8]) -> Result<Option<Accepted>, GssError> {
        let mechs = OidSet::singleton(GSS_MECH_SPNEGO)?;
        // No name: any principal of the (dedicated) keytab is accepted.
        let cred = Cred::acquire(None, None, CredUsage::Accept, Some(&mechs))?;
        let mut ctx = ServerCtx::new(Some(cred));

        let output = ctx.step(token, None)?;
        if !ctx.is_complete() {
            return Ok(None);
        }

        Ok(Some(Accepted {
            principal: ctx.source_name()?.to_string(),
            mutual_token: output.map(|buf| buf.to_vec()),
        }))
    }
}

/// `401 Unauthorized` response with a bare `Negotiate` challenge.
fn challenge() -> Response {
    const NEGOTIATE: HeaderValue = HeaderValue::from_static(Negotiate::SCHEME);
    (StatusCode::UNAUTHORIZED, [(WWW_AUTHENTICATE, NEGOTIATE)]).into_response()
}

/// Middleware authenticating the request with SPNEGO.
///
/// On success, inserts a [`Principal`] in the request extensions and adds the mutual
/// authentication token to the response. Otherwise, responds with a `Negotiate` challenge.
#[instrument(name = "spnego_middleware", skip_all)]
async fn negotiate<A>(State(acceptor): State<A>, mut req: Request, next: Next) -> Response
where
    A: Acceptor + Send + 'static,
{
    let Some(Authorization(Negotiate(token))) = req.headers().typed_get() else {
        return challenge();
    };

    let accepted = match tokio::task::spawn_blocking(move || acceptor.accept(&token)).await {
        Ok(Ok(Some(accepted))) => accepted,
        Ok(Ok(None)) => {
            warn!(msg = "multi-round SPNEGO negotiation is not supported");
            return challenge();
        }
        Ok(Err(err)) => {
            warn!(msg = "SPNEGO negotiation failed", %err);
            return challenge();
        }
        Err(err) => {
            return InternalServerError(err).into_response();
        }
    };

    req.extensions_mut().insert(Principal(accepted.principal));
    let mut res = next.run(req).await;

    if let Some(token) = accepted.mutual_token {
        res.headers_mut()
            .insert(WWW_AUTHENTICATE, Negotiate(token).encode());
    }

    res
}

/// Protect the provided `route` with SPNEGO authentication.
pub(super) fn protect<S>(route: MethodRouter<S>) -> MethodRouter<S>
where
    S: Clone + Send + Sync + 'static,
{
    route.layer(middleware::from_fn_with_state(GssApi, negotiate::<GssApi>))
}

#[cfg(test)]
mod tests {
    use super::*;

    mod negotiate_credential {
        use super::*;

        #[test]
        fn valid_token() {
            let cred = Negotiate::decode(&HeaderValue::from_static("Negotiate dG9rZW4="))
                .expect("decoding with a valid token should not be None");

            assert_eq!(cred.0, b"token");
        }

        #[test]
        fn trimmed_spaces() {
            let cred = Negotiate::decode(&HeaderValue::from_static("Negotiate    dG9rZW4="))
                .expect("decoding with a valid token should not be None");

            assert_eq!(cred.0, b"token");
        }

        #[test]
        fn invalid_base64() {
            let cred = Negotiate::decode(&HeaderValue::from_static("Negotiate !!!"));

            assert!(cred.is_none());
        }

        #[test]
        fn no_token() {
            let cred = Negotiate::decode(&HeaderValue::from_static("Negotiate"));

            assert!(cred.is_none());
        }

        #[test]
        fn empty_token() {
            let cred = Negotiate::decode(&HeaderValue::from_static("Negotiate  "));

            assert!(cred.is_none());
        }

        #[test]
        fn encode() {
            let encoded = Negotiate(b"token".to_vec()).encode();

            assert_eq!(encoded, "Negotiate dG9rZW4=");
        }
    }

    mod negotiate_middleware {
        use axum::body::Body;
        use axum::http::Request;
        use axum::http::header::AUTHORIZATION;
        use axum::{Extension, Router, middleware, routing};
        use libgssapi::error::MajorFlags;
        use tower::ServiceExt;

        use super::*;

        #[derive(Clone)]
        struct FakeAcceptor(fn(&[u8]) -> Result<Option<Accepted>, GssError>);

        impl Acceptor for FakeAcceptor {
            fn accept(&self, token: &[u8]) -> Result<Option<Accepted>, GssError> {
                (self.0)(token)
            }
        }

        async fn test_handler(Extension(Principal(p)): Extension<Principal>) -> Response {
            (StatusCode::IM_A_TEAPOT, [("X-Principal", p)]).into_response()
        }

        /// Create a router using negotiate middleware around an handler intentionnaly
        /// returning HTTP 418 to differentiate from status codes from the middleware.
        fn test_router(fake: FakeAcceptor) -> Router {
            Router::new().route(
                "/",
                routing::post(test_handler).layer(middleware::from_fn_with_state(
                    fake,
                    negotiate::<FakeAcceptor>,
                )),
            )
        }

        #[tokio::test]
        async fn no_auth_header() {
            let req = Request::post("/")
                .body(Body::empty())
                .expect("building request should not fail");

            let acceptor = FakeAcceptor(|_| {
                Ok(Some(Accepted {
                    principal: String::new(),
                    mutual_token: None,
                }))
            });
            let res = test_router(acceptor)
                .oneshot(req)
                .await
                .expect("handling the request should not fail");

            assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
            assert_eq!(res.headers()[WWW_AUTHENTICATE], "Negotiate");
        }

        #[tokio::test]
        async fn basic_auth_header() {
            let req = Request::post("/")
                .header(AUTHORIZATION, "Basic somecred")
                .body(Body::empty())
                .expect("building request should not fail");

            let acceptor = FakeAcceptor(|_| {
                Ok(Some(Accepted {
                    principal: String::new(),
                    mutual_token: None,
                }))
            });
            let res = test_router(acceptor)
                .oneshot(req)
                .await
                .expect("handling the request should not fail");

            assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
            assert_eq!(res.headers()[WWW_AUTHENTICATE], "Negotiate");
        }

        #[tokio::test]
        async fn invalid_base64_auth_header() {
            let req = Request::post("/")
                .header(AUTHORIZATION, "Negotiate !!!")
                .body(Body::empty())
                .expect("building request should not fail");

            let acceptor = FakeAcceptor(|_| {
                Ok(Some(Accepted {
                    principal: String::new(),
                    mutual_token: None,
                }))
            });
            let res = test_router(acceptor)
                .oneshot(req)
                .await
                .expect("handling the request should not fail");

            assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
            assert_eq!(res.headers()[WWW_AUTHENTICATE], "Negotiate");
        }

        #[tokio::test]
        async fn accepted_without_mutual_token() {
            let req = Request::post("/")
                .header(AUTHORIZATION, "Negotiate dG9rZW4=")
                .body(Body::empty())
                .expect("building request should not fail");

            let acceptor = FakeAcceptor(|token| {
                assert_eq!(token, b"token");
                Ok(Some(Accepted {
                    principal: "testuser".into(),
                    mutual_token: None,
                }))
            });
            let res = test_router(acceptor)
                .oneshot(req)
                .await
                .expect("handling the request should not fail");

            assert_eq!(res.status(), StatusCode::IM_A_TEAPOT);
            assert_eq!(res.headers()["X-Principal"], "testuser");
            assert!(!res.headers().contains_key(WWW_AUTHENTICATE));
        }

        #[tokio::test]
        async fn accepted_with_mutual_token() {
            let req = Request::post("/")
                .header(AUTHORIZATION, "Negotiate dG9rZW4=")
                .body(Body::empty())
                .expect("building request should not fail");

            let acceptor = FakeAcceptor(|_| {
                Ok(Some(Accepted {
                    principal: "testuser".into(),
                    mutual_token: Some("mutual_token".into()),
                }))
            });
            let res = test_router(acceptor)
                .oneshot(req)
                .await
                .expect("handling the request should not fail");

            assert_eq!(res.status(), StatusCode::IM_A_TEAPOT);
            assert_eq!(res.headers()["X-Principal"], "testuser");
            assert_eq!(
                res.headers()[WWW_AUTHENTICATE],
                "Negotiate bXV0dWFsX3Rva2Vu"
            );
        }

        #[tokio::test]
        async fn multi_round() {
            let req = Request::post("/")
                .header(AUTHORIZATION, "Negotiate dG9rZW4=")
                .body(Body::empty())
                .expect("building request should not fail");

            let acceptor = FakeAcceptor(|_| Ok(None));
            let res = test_router(acceptor)
                .oneshot(req)
                .await
                .expect("handling the request should not fail");

            assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
            assert_eq!(res.headers()[WWW_AUTHENTICATE], "Negotiate");
        }

        #[tokio::test]
        async fn accept_error() {
            let req = Request::post("/")
                .header(AUTHORIZATION, "Negotiate dG9rZW4=")
                .body(Body::empty())
                .expect("building request should not fail");

            let acceptor = FakeAcceptor(|_| {
                Err(GssError {
                    major: MajorFlags::empty(),
                    minor: 0,
                })
            });
            let res = test_router(acceptor)
                .oneshot(req)
                .await
                .expect("handling the request should not fail");

            assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
            assert_eq!(res.headers()[WWW_AUTHENTICATE], "Negotiate");
        }

        #[tokio::test]
        async fn task_error() {
            let req = Request::post("/")
                .header(AUTHORIZATION, "Negotiate dG9rZW4=")
                .body(Body::empty())
                .expect("building request should not fail");

            let acceptor = FakeAcceptor(|_| {
                panic!();
            });
            let res = test_router(acceptor)
                .oneshot(req)
                .await
                .expect("handling the request should not fail");

            assert_eq!(res.status(), StatusCode::INTERNAL_SERVER_ERROR);
        }
    }
}
