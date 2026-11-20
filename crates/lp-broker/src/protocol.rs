//! Messages between a client (the browser extension through the native helper, or the OS
//! passkey provider) and the app: broker protocol version 2 (9.3c, audit L-5 and L-10).
//!
//! Every frame is a 4-byte little-endian length and a body ([`crate::framing`]). The first frame
//! from the client is a plaintext JSON [`ClientMessage::Hello`]; the second is the first Noise
//! handshake message. After that every frame is binary: its first byte says what it is.
//!
//! ```text
//! client                                         app
//!   {"type":"hello","v":2,"kind":..,"name":..,"clientId":..}  ->   (paired client)
//!   0x00 ‖ Noise NNpsk0 "-> psk, e"                           ->
//!                                                  <-  0x00 ‖ Noise "<- e, ee"
//!                                                  <-  0x01 ‖ {"type":"ready","status":..,"appVersion":..}
//!   0x01 ‖ {"id":1,"op":..}                                   ->
//!                                                  <-  0x01 ‖ {"id":1,"ok":..}
//!
//!   {"type":"hello","v":2,"kind":..,"name":..}                ->   (pairing; only while the
//!   0x00 ‖ Noise NN "-> e"                                    ->    user has the app's pairing
//!                                                  <-  0x00 ‖ Noise "<- e, ee"     window open)
//!                                                  <-  0x01 ‖ {"type":"pairing","code":"123456"}
//!                                                  <-  0x01 ‖ {"type":"paired","clientId":..,"secret":..,"status":..}
//!                                                           | {"type":"denied"}
//! ```
//!
//! * `0x00`: a Noise handshake message. `0x01`: a Noise transport message ([`crate::channel`]),
//!   whose plaintext is a 1-byte flag (0 final, 1 more) and a chunk of at most 60 000 bytes of a
//!   JSON message; a message is at most [`crate::framing::MAX_MESSAGE`] bytes once reassembled.
//! * A frame that starts with `{` is a plaintext JSON [`ServerMessage`] refusal, only before the
//!   handshake has finished: `updateRequired`, `pairingClosed`, `authFailed`, or
//!   `error{code: "busy" | "retryLater" | "tooMany"}`. The connection closes after it.
//! * A `hello` with any other `v` (every older client) gets `{"type":"updateRequired","min":2}`
//!   and nothing else: no pairing, no prompt, no unlock, no fallback.
//!
//! Paired clients use `Noise_NNpsk0_25519_ChaChaPoly_SHA256` with the PSK derived from the secret
//! they got when they paired ([`crate::channel::psk`]), so a pairing made with version 1 keeps
//! working. Pairing uses `Noise_NN_25519_ChaChaPoly_SHA256`; the six-digit code both sides show is
//! derived from its handshake hash ([`crate::channel::comparison_code`]), and the new secret only
//! ever travels inside the encrypted channel.

use std::fmt;

use lp_core::passgen::PasswordOptions;
use lp_core::passkey::{
    PasskeyAssertRequest, PasskeyAssertion, PasskeyCreateRequest, b64u, b64u_list,
};
use lp_core::status::VaultStatus;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::clients::ClientKind;

pub const PROTOCOL_VERSION: u32 = 2;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum ClientMessage {
    Hello {
        v: u32,
        /// Shown to the user when pairing, for example "Chrome extension".
        name: String,
        #[serde(default)]
        kind: ClientKind,
        /// Present for a client that paired before; absent to pair.
        #[serde(default, rename = "clientId", skip_serializing_if = "Option::is_none")]
        client_id: Option<String>,
    },
}

/// What the app sends. The first four are plaintext refusals before the handshake ends; the rest
/// travel only inside the encrypted channel.
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum ServerMessage {
    /// The client speaks an older protocol: it has to be updated.
    UpdateRequired {
        min: u32,
    },
    /// A new client asked to pair while the app's pairing window is closed.
    PairingClosed,
    /// The client id is unknown (never paired, or removed) or the handshake failed (wrong secret).
    AuthFailed,
    Error {
        code: String,
        message: String,
    },
    /// The first encrypted message to a paired client.
    Ready {
        status: VaultStatus,
        #[serde(rename = "appVersion")]
        app_version: String,
    },
    /// A pairing request is waiting for the user; `code` is also shown in the app.
    Pairing {
        code: String,
    },
    Paired {
        #[serde(rename = "clientId")]
        client_id: String,
        secret: String,
        status: VaultStatus,
    },
    Denied,
}

impl ServerMessage {
    /// The message's `type`, for errors and logs (never its contents: `paired` holds a secret).
    pub fn kind(&self) -> &'static str {
        match self {
            ServerMessage::UpdateRequired { .. } => "updateRequired",
            ServerMessage::PairingClosed => "pairingClosed",
            ServerMessage::AuthFailed => "authFailed",
            ServerMessage::Error { .. } => "error",
            ServerMessage::Ready { .. } => "ready",
            ServerMessage::Pairing { .. } => "pairing",
            ServerMessage::Paired { .. } => "paired",
            ServerMessage::Denied => "denied",
        }
    }
}

impl fmt::Debug for ServerMessage {
    // `paired` carries the client's secret: it must never end up in logs.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ServerMessage::Error { code, .. } => write!(f, "ServerMessage::Error({code})"),
            other => write!(f, "ServerMessage::{}", other.kind()),
        }
    }
}

/// How strictly the site wants the user checked, as in WebAuthn.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum UserVerification {
    Required,
    #[default]
    Preferred,
    Discouraged,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "camelCase")]
pub enum Request {
    /// Vault status and device name. Never prompts.
    Status,
    /// Asks the app to unlock (Windows Hello, or opens the window).
    Unlock,
    Lock,
    /// Logins for a page. Never prompts: a locked vault answers `locked`.
    FindLogins {
        origin: String,
    },
    /// Titles and usernames matching `query`, no secrets.
    SearchItems {
        query: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        limit: Option<usize>,
    },
    /// Username, password and 2FA code for a login. `force` fills a login that was saved for a
    /// different site (the user chose it from the full list).
    FillLogin {
        // Not `id`: that name is the request id on the envelope.
        #[serde(rename = "itemId")]
        item_id: String,
        origin: String,
        #[serde(default)]
        force: bool,
    },
    SaveLogin {
        origin: String,
        username: String,
        password: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        title: Option<String>,
    },
    /// What `SaveLogin` with these values would do, without doing it: `{status: "new" | "update" |
    /// "unchanged"}`. The extension asks before it offers to save a sign-in, so a login that is
    /// already saved is not offered again. Never prompts and never unlocks: a locked vault answers
    /// `locked`. Extension clients only.
    ///
    /// What it reveals: whether this user name has a login for this site and whether its password
    /// is this one. A paired extension already gets more than that without a prompt, because
    /// `FindLogins` lists the user names for any site and `FillLogin` returns the password of a
    /// login saved for that site; so this gives it nothing new.
    CheckLogin {
        origin: String,
        username: String,
        password: String,
    },
    GeneratePassword {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        options: Option<PasswordOptions>,
    },
    PasskeyCandidates {
        origin: String,
        #[serde(rename = "rpId")]
        rp_id: String,
        #[serde(default, with = "b64u_list")]
        allow: Vec<Vec<u8>>,
    },
    /// Metadata of every passkey in the vault (no private keys), for the Windows passkey
    /// provider's credential cache. Never prompts: a locked vault answers `locked`.
    PasskeyListAll,
    PasskeyCreate {
        #[serde(flatten)]
        request: PasskeyCreateRequest,
        #[serde(default)]
        uv: UserVerification,
    },
    PasskeyAssert {
        #[serde(flatten)]
        request: PasskeyAssertRequest,
        #[serde(default)]
        uv: UserVerification,
    },
    /// Sign-in in ONE request, for the Windows passkey provider: the app unlocks if needed (that
    /// unlock is the user check, so Windows Hello is shown once), finds the passkeys for `rp_id`
    /// limited to `allow` as `PasskeyCandidates` does, and signs when exactly one matches. None is
    /// `notFound`, several is `ambiguous` (nothing is signed and the user is not asked). The reply
    /// is the same as `PasskeyAssert`'s.
    PasskeyAssertAny {
        origin: String,
        #[serde(rename = "rpId")]
        rp_id: String,
        #[serde(default, with = "b64u_list")]
        allow: Vec<Vec<u8>>,
        /// SHA-256 of the client data JSON.
        #[serde(rename = "clientDataHash", with = "b64u")]
        client_data_hash: Vec<u8>,
        #[serde(default)]
        uv: UserVerification,
    },
}

impl Request {
    /// Operations a provider-kind client may use.
    pub fn allowed_for_provider(&self) -> bool {
        matches!(
            self,
            Request::Status
                | Request::Unlock
                | Request::PasskeyCandidates { .. }
                | Request::PasskeyListAll
                | Request::PasskeyCreate { .. }
                | Request::PasskeyAssert { .. }
                | Request::PasskeyAssertAny { .. }
        )
    }

    /// Operations only a provider-kind client may use (the extension has its own, richer flow).
    /// `PasskeyListAll` is for the Windows credential cache: it lists every passkey with no prompt,
    /// which the extension never needs and which would sidestep the check that `SearchItems` has.
    pub fn provider_only(&self) -> bool {
        matches!(
            self,
            Request::PasskeyAssertAny { .. } | Request::PasskeyListAll
        )
    }

    /// Operations that reveal a secret, sign, or write: these may ask the user to unlock first.
    pub fn is_interactive(&self) -> bool {
        matches!(
            self,
            Request::FillLogin { .. }
                | Request::SaveLogin { .. }
                | Request::PasskeyCreate { .. }
                | Request::PasskeyAssert { .. }
                | Request::PasskeyAssertAny { .. }
        )
    }
}

/// The reply to [`Request::PasskeyAssertAny`]: the same assertion as `PasskeyAssert` gives, plus the
/// names of the passkey that was chosen (the provider has no vault to look them up in).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AssertedPasskey {
    #[serde(flatten)]
    pub assertion: PasskeyAssertion,
    #[serde(default, rename = "userName")]
    pub user_name: String,
    #[serde(default, rename = "userDisplayName")]
    pub user_display_name: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RequestEnvelope {
    pub id: u64,
    #[serde(flatten)]
    pub request: Request,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ErrorBody {
    pub code: String,
    pub message: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ResponseEnvelope {
    pub id: u64,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<ErrorBody>,
}

impl ResponseEnvelope {
    pub fn success(id: u64, result: Value) -> Self {
        Self {
            id,
            ok: true,
            result: Some(result),
            error: None,
        }
    }

    pub fn failure(id: u64, code: &str, message: impl Into<String>) -> Self {
        Self {
            id,
            ok: false,
            result: None,
            error: Some(ErrorBody {
                code: code.to_string(),
                message: message.into(),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_parse_from_the_json_the_extension_sends() {
        let find: RequestEnvelope =
            serde_json::from_str(r#"{"id":1,"op":"findLogins","origin":"https://example.com"}"#)
                .unwrap();
        assert_eq!(find.id, 1);
        assert!(
            matches!(find.request, Request::FindLogins { ref origin } if origin == "https://example.com")
        );

        let create: RequestEnvelope = serde_json::from_str(
            r#"{"id":2,"op":"passkeyCreate","origin":"https://example.com","rpId":"example.com",
                "userHandle":"dXNlcg","userName":"alice","algorithms":[-7],"uv":"required"}"#,
        )
        .unwrap();
        let Request::PasskeyCreate { request, uv } = create.request else {
            panic!("passkeyCreate")
        };
        assert_eq!(request.user_handle, b"user");
        assert_eq!(request.rp_id, "example.com");
        assert_eq!(uv, UserVerification::Required);
        assert!(!request.user_verified, "defaults to not verified");

        let assert_req: RequestEnvelope = serde_json::from_str(
            r#"{"id":3,"op":"passkeyAssert","origin":"https://example.com","rpId":"example.com",
                "itemId":"x","clientDataHash":"AAAA"}"#,
        )
        .unwrap();
        assert!(matches!(
            assert_req.request,
            Request::PasskeyAssert {
                uv: UserVerification::Preferred,
                ..
            }
        ));

        assert!(serde_json::from_str::<RequestEnvelope>(r#"{"id":4,"op":"nope"}"#).is_err());
        assert!(serde_json::from_str::<RequestEnvelope>(r#"{"op":"status"}"#).is_err());
    }

    #[test]
    fn handshake_messages_use_camel_case() {
        let hello: ClientMessage = serde_json::from_str(
            r#"{"type":"hello","v":2,"name":"Chrome","kind":"provider","clientId":"abc"}"#,
        )
        .unwrap();
        assert!(matches!(
            hello,
            ClientMessage::Hello {
                v: 2,
                kind: ClientKind::Provider,
                ..
            }
        ));
        let ready = serde_json::to_string(&ServerMessage::Ready {
            status: VaultStatus::Locked,
            app_version: "1".into(),
        })
        .unwrap();
        assert_eq!(
            ready,
            r#"{"type":"ready","status":"locked","appVersion":"1"}"#
        );
        assert_eq!(
            serde_json::to_string(&ServerMessage::UpdateRequired { min: 2 }).unwrap(),
            r#"{"type":"updateRequired","min":2}"#
        );
        assert_eq!(
            serde_json::to_string(&ServerMessage::PairingClosed).unwrap(),
            r#"{"type":"pairingClosed"}"#
        );
        // A paired message never shows its secret when printed.
        let paired = ServerMessage::Paired {
            client_id: "c".into(),
            secret: "very-secret".into(),
            status: VaultStatus::Unlocked,
        };
        assert!(!format!("{paired:?}").contains("very-secret"));
    }

    #[test]
    fn providers_only_get_passkey_operations() {
        assert!(Request::Status.allowed_for_provider());
        assert!(!Request::Lock.allowed_for_provider());
        assert!(
            !Request::FindLogins {
                origin: String::new()
            }
            .allowed_for_provider()
        );
        assert!(
            !Request::FillLogin {
                item_id: String::new(),
                origin: String::new(),
                force: false
            }
            .allowed_for_provider()
        );
        assert!(Request::Unlock.allowed_for_provider());
        assert!(Request::PasskeyListAll.allowed_for_provider());
        let any = Request::PasskeyAssertAny {
            origin: String::new(),
            rp_id: String::new(),
            allow: vec![],
            client_data_hash: vec![],
            uv: UserVerification::Required,
        };
        assert!(any.allowed_for_provider() && any.is_interactive() && any.provider_only());
        assert!(!Request::Unlock.provider_only() && Request::PasskeyListAll.provider_only());
        assert!(
            !Request::PasskeyListAll.is_interactive(),
            "listing never prompts"
        );
        assert!(!Request::Status.is_interactive());
        assert!(
            !Request::FindLogins {
                origin: String::new()
            }
            .is_interactive()
        );
        let check = Request::CheckLogin {
            origin: String::new(),
            username: String::new(),
            password: String::new(),
        };
        assert!(
            !check.allowed_for_provider() && !check.provider_only() && !check.is_interactive(),
            "checking a login is for the extension and never prompts"
        );
    }

    #[test]
    fn check_login_parses_from_the_json_the_extension_sends() {
        let env: RequestEnvelope = serde_json::from_str(
            r#"{"id":9,"op":"checkLogin","origin":"https://example.com","username":"alice","password":"pw"}"#,
        )
        .unwrap();
        assert!(matches!(
            env.request,
            Request::CheckLogin { ref origin, ref username, ref password }
                if origin == "https://example.com" && username == "alice" && password == "pw"
        ));
        // Every field is required, as for `saveLogin`.
        assert!(
            serde_json::from_str::<RequestEnvelope>(
                r#"{"id":9,"op":"checkLogin","origin":"https://example.com","username":"alice"}"#
            )
            .is_err()
        );
    }

    #[test]
    fn an_any_assertion_reply_is_an_assertion_with_names() {
        let reply = serde_json::json!({
            "itemId": "i", "credentialId": "AQI", "authData": "AQI", "signature": "AQI",
            "userHandle": "AQI", "userName": "alice", "userDisplayName": "Alice",
        });
        let any: AssertedPasskey = serde_json::from_value(reply.clone()).unwrap();
        assert_eq!(any.user_name, "alice");
        assert_eq!(any.assertion.credential_id, vec![1, 2]);
        assert_eq!(serde_json::to_value(&any).unwrap(), reply);
        // A plain `PasskeyAssert` reply (no names) still parses, and so does this one as one.
        let plain: PasskeyAssertion = serde_json::from_value(reply).unwrap();
        assert_eq!(plain.item_id, "i");
        let nameless: AssertedPasskey = serde_json::from_value(serde_json::json!({
            "itemId": "i", "credentialId": "AQI", "authData": "AQI", "signature": "AQI",
            "userHandle": "AQI",
        }))
        .unwrap();
        assert!(nameless.user_name.is_empty());
    }

    #[test]
    fn the_list_all_request_has_a_stable_wire_name() {
        let env: RequestEnvelope =
            serde_json::from_str(r#"{"id":7,"op":"passkeyListAll"}"#).unwrap();
        assert_eq!(env.id, 7);
        assert!(matches!(env.request, Request::PasskeyListAll));
        assert_eq!(
            serde_json::to_string(&env).unwrap(),
            r#"{"id":7,"op":"passkeyListAll"}"#
        );
    }

    #[test]
    fn every_request_survives_serializing_and_parsing_again() {
        let requests = vec![
            (Request::Status, "status"),
            (Request::Unlock, "unlock"),
            (Request::Lock, "lock"),
            (
                Request::FindLogins {
                    origin: "https://example.com".into(),
                },
                "findLogins",
            ),
            (
                Request::SearchItems {
                    query: "ex".into(),
                    limit: Some(5),
                },
                "searchItems",
            ),
            (
                Request::FillLogin {
                    item_id: "i".into(),
                    origin: "https://example.com".into(),
                    force: true,
                },
                "fillLogin",
            ),
            (
                Request::SaveLogin {
                    origin: "https://example.com".into(),
                    username: "a".into(),
                    password: "b".into(),
                    title: None,
                },
                "saveLogin",
            ),
            (
                Request::CheckLogin {
                    origin: "https://example.com".into(),
                    username: "a".into(),
                    password: "b".into(),
                },
                "checkLogin",
            ),
            (
                Request::GeneratePassword { options: None },
                "generatePassword",
            ),
            (
                Request::PasskeyCandidates {
                    origin: "https://example.com".into(),
                    rp_id: "example.com".into(),
                    allow: vec![vec![1, 2, 3], vec![4]],
                },
                "passkeyCandidates",
            ),
            (Request::PasskeyListAll, "passkeyListAll"),
            (
                Request::PasskeyCreate {
                    request: PasskeyCreateRequest {
                        origin: "https://example.com".into(),
                        rp_id: "example.com".into(),
                        rp_name: "Example".into(),
                        user_handle: vec![9; 16],
                        user_name: "alice".into(),
                        user_display_name: "Alice".into(),
                        algorithms: vec![-7],
                        exclude: vec![vec![5, 6]],
                        user_verified: false,
                    },
                    uv: UserVerification::Required,
                },
                "passkeyCreate",
            ),
            (
                Request::PasskeyAssert {
                    request: PasskeyAssertRequest {
                        origin: "https://example.com".into(),
                        rp_id: "example.com".into(),
                        item_id: "item".into(),
                        client_data_hash: vec![7; 32],
                        user_verified: false,
                    },
                    uv: UserVerification::Discouraged,
                },
                "passkeyAssert",
            ),
            (
                Request::PasskeyAssertAny {
                    origin: "https://example.com".into(),
                    rp_id: "example.com".into(),
                    allow: vec![vec![1, 2, 3]],
                    client_data_hash: vec![7; 32],
                    uv: UserVerification::Required,
                },
                "passkeyAssertAny",
            ),
        ];
        for (n, (request, op)) in requests.into_iter().enumerate() {
            let sent = RequestEnvelope {
                id: n as u64 + 1,
                request,
            };
            let wire = serde_json::to_value(&sent).unwrap();
            assert_eq!(wire["op"], op);
            assert_eq!(wire["id"], n as u64 + 1);
            let parsed: RequestEnvelope = serde_json::from_value(wire.clone()).unwrap();
            assert_eq!(parsed.id, sent.id);
            assert_eq!(serde_json::to_value(&parsed).unwrap(), wire, "{op}");
        }
    }
}
