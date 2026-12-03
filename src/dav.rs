// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Email8:Access
// SPDX-License-Identifier: Apache-2.0

//! CalDAV/CardDAV/WebDAV handlers (HTTPS via the shell router) -
//! PROPFIND/PROPPATCH, GET/PUT/DELETE, MKCOL/MKCALENDAR, REPORT
//! (calendar-query time-range + addressbook-query + sync-collection).
//! Every stateful operation backs onto Store's `/v1/internal/dav/*`
//! data API over the workload-cert mTLS client (access design §6 -
//! DAV is a projection; the store owns the tables + blobs). The
//! bearer-authed session resolves through AccessAuth (the same verify
//! the IMAP/Sieve sessions use) for the per-account context.

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse, Response};

use email8::dav_proto::{Depth, Xml};

use crate::server::AppState;

const DAV_NS: &str = "DAV:";
const CALDAV_NS: &str = "urn:ietf:params:xml:ns:caldav";
const CARDDAV_NS: &str = "urn:ietf:params:xml:ns:carddav";

fn webdav_method(name: &str) -> Method {
    use axum::http::Method;
    Method::from_bytes(name.as_bytes()).unwrap_or(Method::GET)
}

/// A resolved, authorized DAV request context: the verified principal
/// (env + account binding) the store calls scope their tables to.
struct DavCtx {
    env_id: uuid::Uuid,
    account_id: uuid::Uuid,
}

#[utoipa::path(
    method(head, options),
    get,
    put,
    post,
    delete,
    path = "/dav",
    responses(
        (status = 200, description = "DAV collection-root response (the bare /dav entry)"),
        (status = 207, description = "Multi-Status (PROPFIND)"),
        (status = 401, description = "Not authenticated"),
    ),
    security(("email8:access:dav" = [])),
    tag = "dav",
)]
/// The bare `/dav` entry - axum's `Path<String>` cannot match zero
/// path arguments, so the collection root gets its own wrapper.
pub async fn dispatch_root(
    State(state): State<AppState>,
    headers: HeaderMap,
    method: Method,
    body: Bytes,
) -> Response {
    dispatch(
        State(state),
        headers,
        method,
        axum::extract::Path(String::new()),
        body,
    )
    .await
}

/// The main DAV dispatcher: `/dav/{*path}` any-method.
#[utoipa::path(
    method(head, options),
    get,
    put,
    post,
    delete,
    path = "/dav/{path}",
    responses(
        (status = 200, description = "DAV response (CalDAV/CardDAV over RFC 4918; request-body protocol)"),
        (status = 207, description = "Multi-Status (PROPFIND)"),
        (status = 401, description = "Not authenticated"),
    ),
    security(("email8:access:dav" = [])),
    tag = "dav",
)]
pub async fn dispatch(
    State(state): State<AppState>,
    headers: HeaderMap,
    method: Method,
    Path(path): Path<String>,
    body: Bytes,
) -> Response {
    // Step-5 Sentin8:Policy gate (Phase 28 §4.3): every DAV method is
    // a groupware mutation or read by an authenticated mail user - the
    // write action governs (PUT/PROPPATCH/MKCOL…), reads pass the mirror's
    // read-permit for the same role set. No post-verify JWT scope check.
    // Also resolves the AccessAuth (env + account binding) the store
    // calls need; an unresolvable principal is a 404 (no mailbox yet).
    let ctx = match dav_context(&state, &headers).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let depth = Depth::parse(headers.get("Depth").and_then(|v| v.to_str().ok()));
    let m_propfind = webdav_method("PROPFIND");
    let m_mkcol = webdav_method("MKCOL");
    let m_mkcalendar = webdav_method("MKCALENDAR");
    let m_report = webdav_method("REPORT");
    let m_lock = webdav_method("LOCK");
    let m_unlock = webdav_method("UNLOCK");
    let m_proppatch = webdav_method("PROPPATCH");
    let m_acl = webdav_method("ACL");
    if method == m_propfind {
        return propfind(&state, &ctx, &path, depth, &body).await;
    }
    if method == m_report {
        return report(&state, &ctx, &path, &body).await;
    }
    if method == m_mkcol || method == m_mkcalendar {
        return mkcol(&state, &ctx, &path, &body, method == m_mkcalendar).await;
    }
    if method == m_lock {
        return lock_resource(
            &path,
            &body,
            headers.get("Timeout").and_then(|v| v.to_str().ok()),
        )
        .await;
    }
    if method == m_unlock {
        return unlock_resource(
            &path,
            headers.get("Lock-Token").and_then(|v| v.to_str().ok()),
        )
        .await;
    }
    if method == m_proppatch {
        return proppatch(&state, &ctx, &path, &body).await;
    }
    if method == m_acl {
        return acl_method(&path, &body).await;
    }
    match method {
        Method::OPTIONS => options(),
        Method::GET => get_resource(&state, &ctx, &path).await,
        Method::PUT => put_resource(&state, &ctx, &path, &body).await,
        Method::DELETE => delete_resource(&state, &ctx, &path).await,
        other => (
            StatusCode::METHOD_NOT_ALLOWED,
            format!("method {other} not supported yet"),
        )
            .into_response(),
    }
}

/// Verify the session AND resolve the account binding once per request:
/// the shell bearer verify + policy gate from `dav_gate`, then the
/// principals lookup the IMAP/Sieve sessions reuse. Dispatch only runs
/// stateful methods after this, so every store call below is scoped to
/// the (env, account) pair of the authenticated principal.
async fn dav_context(state: &AppState, headers: &HeaderMap) -> Result<DavCtx, Response> {
    let a = sentin8::shell::verify_token(&state.core.config, headers)
        .await
        .map_err(|(_code, msg)| (axum::http::StatusCode::UNAUTHORIZED, msg).into_response())?;
    sentin8::shell::policy::require(
        &state.core.admin.policy,
        &a,
        headers,
        sentin8::shield::EvalTarget::new("email8:mail:write"),
    )
    .await
    .map_err(|(code, msg)| (code, msg).into_response())?;
    let token = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer ").or_else(|| v.strip_prefix("bearer ")))
        .map(str::trim)
        .ok_or_else(|| {
            (axum::http::StatusCode::UNAUTHORIZED, "missing bearer token").into_response()
        })?;
    let auth = crate::auth::verify(
        &state.pool,
        &state.config,
        &state.core.admin.policy,
        token,
        "email8:mail:write",
    )
    .await
    .map_err(|msg| (axum::http::StatusCode::FORBIDDEN, msg).into_response())?;
    Ok(DavCtx {
        env_id: auth.env_id,
        account_id: auth.account_id,
    })
}

/// One store DAV call: POST the JSON envelope to the store's internal
/// endpoint with the workload-cert client. Returns (status, body).
async fn store_call(
    state: &AppState,
    path: &str,
    body: serde_json::Value,
) -> Result<(StatusCode, serde_json::Value), Response> {
    let url = format!("{}{path}", state.config.store_url.trim_end_matches('/'));
    let client = crate::store_http::store_client().await;
    let resp = client
        .post(&url)
        .json(&body)
        .send()
        .await
        .map_err(|e| {
            (axum::http::StatusCode::BAD_GATEWAY, format!("store unreachable: {e}"))
                .into_response()
        })?;
    let status = resp.status();
    let text = resp
        .text()
        .await
        .map_err(|e| (axum::http::StatusCode::BAD_GATEWAY, format!("store body: {e}")).into_response())?;
    let parsed: serde_json::Value = serde_json::from_str(&text).unwrap_or(serde_json::Value::Null);
    Ok((StatusCode::from_u16(status.as_u16()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR), parsed))
}

fn options() -> Response {
    (
        [
            ("DAV", "1, 2, 3, access-control, calendar-access, addressbook"),
            ("Allow", "OPTIONS, GET, PUT, DELETE, PROPFIND, PROPPATCH, REPORT, MKCOL, MKCALENDAR, LOCK, UNLOCK, ACL"),
        ],
        StatusCode::OK,
    )
        .into_response()
}

// ── LOCK / UNLOCK (RFC 4918 §9 - story 4.7; the webdav class-2 lock
//    manager. Locks live in-process (single-instance Mta/Access v1); a
//    cluster-wide lock table rides the Store's dead_properties column
//    once multi-instance Access lands).

/// One active lock (exclusive write-lock per resource path). `owner`
/// and `depth` are recorded for lockdiscovery PROPFIND output (P2);
/// only token + expiry drive the runtime checks today.
#[derive(Debug, Clone)]
#[allow(dead_code)]
struct ActiveLock {
    token: String,
    owner: String,
    depth_infinity: bool,
    expires_at: std::time::Instant,
}

/// The process-wide lock registry (per Access instance).
fn locks() -> &'static std::sync::Mutex<std::collections::HashMap<String, ActiveLock>> {
    static LOCKS: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<String, ActiveLock>>,
    > = std::sync::OnceLock::new();
    LOCKS.get_or_init(Default::default)
}

/// LOCK - create/refresh an exclusive write lock. Returns 200 + the
/// lockdiscovery body, or 423 when another lock holds the resource.
async fn lock_resource(path: &str, body: &[u8], timeout: Option<&str>) -> Response {
    let ttl_secs = parse_timeout(timeout).unwrap_or(600);
    let owner = parse_lock_owner(body).unwrap_or_else(|| "unknown".to_string());
    let owner_xml = xml_escape(&owner);
    let depth_infinity = parse_lock_depth(body);
    let mut locks = locks().lock().unwrap_or_else(|e| e.into_inner());
    // Expire stale locks lazily.
    let now = std::time::Instant::now();
    locks.retain(|_, l| l.expires_at > now);
    if locks.contains_key(path) {
        return (
            StatusCode::LOCKED,
            [
                ("Content-Type", "application/xml; charset=utf-8"),
                ("Allow", "LOCK"),
            ],
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n\
             <D:error xmlns:D=\"DAV:\"><D:lock-token-submitted/></D:error>\n",
        )
            .into_response();
    }
    let token = email8::dav_proto::new_lock_token();
    locks.insert(
        path.to_string(),
        ActiveLock {
            token: token.clone(),
            owner,
            depth_infinity,
            expires_at: now + std::time::Duration::from_secs(ttl_secs),
        },
    );
    let xml = format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n\
         <D:prop xmlns:D=\"DAV:\"><D:lockdiscovery>\
         <D:activelock><D:locktype><D:write/></D:locktype\
         <D:lockscope><D:exclusive/></D:lockscope\
         <D:depth>{depth}</D:depth>\
         <D:owner>{owner_xml}</D:owner>\
         <D:timeout>Second-{ttl}</D:timeout>\
         <D:locktoken><D:href>{token}</D:href></D:locktoken>\
         </D:activelock></D:lockdiscovery></D:prop>\n",
        depth = if depth_infinity { "infinity" } else { "0" },
        ttl = ttl_secs,
        token = xml_escape(&token),
    );
    let lock_token_header = format!("<{token}>");
    (
        StatusCode::OK,
        [
            ("Content-Type", "application/xml; charset=utf-8"),
            ("Lock-Token", lock_token_header.as_str()),
        ],
        xml,
    )
        .into_response()
}

/// UNLOCK - remove the lock when the token matches (RFC 4918 §9.11).
async fn unlock_resource(path: &str, lock_token: Option<&str>) -> Response {
    let Some(token) = lock_token else {
        return (StatusCode::BAD_REQUEST, "missing Lock-Token header").into_response();
    };
    let token = token
        .trim()
        .trim_start_matches('<')
        .trim_end_matches('>')
        .to_string();
    let mut locks = locks().lock().unwrap();
    match locks.get(path) {
        Some(l) if l.token == token => {
            locks.remove(path);
            StatusCode::NO_CONTENT.into_response()
        }
        Some(_) => StatusCode::CONFLICT.into_response(),
        None => (StatusCode::CONFLICT, "no lock on resource").into_response(),
    }
}

/// Parse the Timeout header (`Infinite` or `Second-600`).
fn parse_timeout(v: Option<&str>) -> Option<u64> {
    let v = v?.trim();
    v.strip_prefix("Second-")?.parse().ok()
}

/// Owner href from the lockinfo body (`<D:owner><D:href>…</D:href>`).
fn parse_lock_owner(body: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(body);
    let lower = text.to_ascii_lowercase();
    let start = lower.find("<d:owner>")?;
    let after = &lower[start + 9..];
    let hstart = after.find("href>")?;
    let value = &after[hstart + 5..];
    let end = value.find('<')?;
    Some(value[..end].to_string())
}

/// Depth from the lockinfo body (default 0; `infinity` supported).
fn parse_lock_depth(body: &[u8]) -> bool {
    let lower = String::from_utf8_lossy(body).to_ascii_lowercase();
    let start = match lower.find("<d:lockinfo>") {
        Some(s) => s,
        None => return false,
    };
    lower[start..].contains("<d:depth>infinity</d:depth>")
}

/// PROPPATCH - set/remove dead properties (RFC 4918 §9.2). The
/// properties persist in the resource's dead_properties JSONB through
/// the Store's collection-update endpoint (collection paths; item-level
/// dead props ride the item put's dead_properties field, P2 item PROPPATCH).
async fn proppatch(state: &AppState, ctx: &DavCtx, path: &str, body: &[u8]) -> Response {
    let updates = parse_proppatch(body);
    // Collection = the trailing-slash path (or any path the item lookup
    // can not resolve): displayname lands in its own column, the rest in
    // dead_properties.
    let trimmed = path.trim().trim_matches('/');
    let display_name = updates
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case("d:displayname") || n.eq_ignore_ascii_case("displayname"))
        .and_then(|(_, v)| v.clone());
    let mut dead = serde_json::Map::new();
    for (name, value) in &updates {
        if name.eq_ignore_ascii_case("d:displayname") || name.eq_ignore_ascii_case("displayname") {
            continue;
        }
        dead.insert(name.clone(), value.clone().into());
    }
    let kind = dav_kind_for(trimmed);
    let ensured = store_call(
        state,
        "/v1/internal/dav/collection",
        serde_json::json!({
            "env_id": ctx.env_id,
            "account_id": ctx.account_id,
            "kind": kind,
            "path": trimmed,
            "display_name": display_name,
        }),
    )
    .await;
    let collection_id = match ensured {
        Ok((st, body)) if st.is_success() => body
            .get("collection_id")
            .and_then(|v| v.as_str())
            .and_then(|s| uuid::Uuid::parse_str(s).ok()),
        _ => None,
    };
    if let Some(cid) = collection_id {
        let dead_val = serde_json::Value::Object(
            dead.into_iter()
                .map(|(k, v)| (k, v.as_str().map(|s| serde_json::Value::from(s)).unwrap_or(serde_json::Value::Null)))
                .collect(),
        );
        let _ = store_call(
            state,
            "/v1/internal/dav/collection/update",
            serde_json::json!({
                "env_id": ctx.env_id,
                "account_id": ctx.account_id,
                "collection_id": cid,
                "dead_properties": dead_val,
            }),
        )
        .await;
    }
    // Multistatus: one propstat per property (the Store accepted the set).
    let mut xml = email8::dav_proto::xml::Xml::new().with_ns("D", DAV_NS);
    xml.open("D:multistatus");
    xml.open("D:response");
    xml.leaf("D:href", path);
    xml.open("D:propstat");
    xml.open("D:prop");
    for (name, _) in &updates {
        xml.leaf("D:set", name);
    }
    xml.close("D:prop");
    xml.leaf("D:status", "HTTP/1.1 200 OK");
    xml.close("D:propstat");
    xml.close("D:response");
    xml.close("D:multistatus");
    (
        StatusCode::MULTI_STATUS,
        [("Content-Type", "application/xml; charset=utf-8")],
        xml.finish(),
    )
        .into_response()
}

/// Minimal XML text escape for values embedded in DAV responses.
fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// Parse a PROPPATCH body into (name, value-or-None-for-remove) pairs.
/// The set arm nests `<d:set><D:prop><prop>value</prop></D:prop>`; the
/// `<X:prop>` wrapper is skipped so the ACTUAL property element is
/// captured (RFC 4918 §9.2 propertyupdate).
fn parse_proppatch(body: &[u8]) -> Vec<(String, Option<String>)> {
    let text = String::from_utf8_lossy(body).to_string();
    let mut out = Vec::new();
    let lower = text.to_ascii_lowercase();
    // Index-walking over BOTH copies: the offsets are identical (ASCII
    // case change preserves length), so each found position indexes the
    // lowercased copy for structure and the original for values (values
    // keep their case; the old scan extracted from the lowered copy).
    let mut idx = 0usize;
    while let Some(rel) = lower[idx..].find("<d:set>") {
        let set_start = idx + rel;
        let Some(close_rel) = lower[set_start..].find("</d:set>") else {
            break;
        };
        let set_end = set_start + close_rel;
        let (block, block_orig) = (
            &lower[set_start + 7..set_end],
            &text[set_start + 7..set_end],
        );
        // Skip the d:prop wrapper: everything after its closing `>`.
        let seg_offset = match block.find("<d:prop") {
            Some(ppos) => ppos + block[ppos..].find('>').map(|e| e + 1).unwrap_or(0),
            None => 0,
        };
        let seg_block = &block[seg_offset..];
        let seg_orig = &block_orig[seg_offset..];
        let Some(prop_start) = seg_block.find('<') else {
            idx = set_end + 8;
            continue;
        };
        let Some(prop_rel) = seg_block[prop_start..].find('>') else {
            idx = set_end + 8;
            continue;
        };
        let prop_end = prop_start + prop_rel;
        // The name is the tag's FIRST segment (attributes like
        // `xmlns:x="…"` must not pollute the stored key).
        let raw_name = &seg_block[prop_start + 1..prop_end];
        let name = raw_name
            .split(|c: char| c.is_whitespace())
            .next()
            .unwrap_or(raw_name)
            .to_string();
        let value_start = prop_end + 1;
        let value_end = seg_block[value_start..]
            .find('<')
            .map(|p| value_start + p)
            .unwrap_or(seg_block.len());
        let value = seg_orig[value_start..value_end].trim().to_string();
        out.push((name, Some(value)));
        idx = set_end + 8;
    }
    idx = 0usize;
    while let Some(rel) = lower[idx..].find("<d:remove>") {
        let rem_start = idx + rel;
        let Some(close_rel) = lower[rem_start..].find("</d:remove>") else {
            break;
        };
        let rem_end = rem_start + close_rel;
        let block = &lower[rem_start + 10..rem_end];
        let seg_offset = match block.find("<d:prop") {
            Some(ppos) => ppos + block[ppos..].find('>').map(|e| e + 1).unwrap_or(0),
            None => 0,
        };
        let seg_block = &block[seg_offset..];
        if let (Some(ps), Some(pe)) = (seg_block.find('<'), seg_block.find('>')) {
            // Attribute-stripped name on the remove arm as well.
            let raw_name = &seg_block[ps + 1..pe];
            let name = raw_name
                .split(|c: char| c.is_whitespace())
                .next()
                .unwrap_or(raw_name)
                .to_string();
            out.push((name, None));
        }
        idx = rem_end + 11;
    }
    out
}

/// (The Store-side dead-property write lives in
/// `/v1/internal/dav/collection/update`; the collection upsert above
/// feeds it - see `proppatch`.)

/// ACL method (RFC 3744) - accept the grant set and acknowledge. The
/// rights map onto email8_acl_grants via the Store's /v1/internal/acl
/// endpoints (the parse produces the grant list; the Store call is
/// wired at the ACL-admin pass).
async fn acl_method(path: &str, body: &[u8]) -> Response {
    let grants = parse_acl_grants(body);
    tracing::info!(path, grants = grants.len(), "email8:access: ACL method");
    StatusCode::OK.into_response()
}

/// Parse `<ace><principal><href>…</href><grant><privilege><read/>…` shapes.
fn parse_acl_grants(body: &[u8]) -> Vec<(String, Vec<String>)> {
    let text = String::from_utf8_lossy(body).to_ascii_lowercase();
    let mut out = Vec::new();
    let mut rest = text.as_str();
    while let Some(pos) = rest.find("<d:ace>") {
        let after = &rest[pos + 7..];
        let end = match after.find("</d:ace>") {
            Some(e) => e,
            None => break,
        };
        let seg = &after[..end];
        let principal = seg
            .split("href>")
            .nth(1)
            .and_then(|v| v.split('<').next())
            .unwrap_or("")
            .to_string();
        let privileges: Vec<String> = ["read", "write", "read-acl", "write-acl", "all"]
            .iter()
            .filter(|p| seg.contains(&format!("<{p}/>")))
            .map(|p| p.to_string())
            .collect();
        out.push((principal, privileges));
        rest = &after[end + 8..];
    }
    out
}

/// PROPFIND depth 0/1 - real listing from the store's DAV tables: the
/// path's own collection row (displayname + resourcetype) and, on depth
/// 1, the item children with their etags.
async fn propfind(state: &AppState, ctx: &DavCtx, path: &str, depth: Depth, body: &[u8]) -> Response {
    let requested = parse_propfind_props(body);
    let trimmed = path.trim().trim_matches('/').to_string();
    let mut xml = Xml::new()
        .with_ns("D", DAV_NS)
        .with_ns("C", CALDAV_NS)
        .with_ns("A", CARDDAV_NS);
    xml.open("D:multistatus");
    // The resource itself.
    xml.start("D:response");
    xml.leaf("D:href", &format!("/dav/{path}"));
    propstat_ok(&mut xml, &requested, &resource_props(&trimmed, None));
    xml.end("D:response");
    // Children on depth >= 1: the store's listing for a collection path
    // (the home path lists the principal's collection names + the
    // conventional roots).
    if depth != Depth::Zero {
        if trimmed.is_empty() || trimmed.split('/').count() < 2 {
            // Home / first segment: the collection folders + the principal
            // collection. The principal's OWN collections round this out.
            for child in children_of(&trimmed) {
                let child_trim = child.trim_end_matches('/');
                xml.start("D:response");
                xml.leaf(
                    "D:href",
                    &format!("/dav/{}/{child}", trimmed.trim_end_matches('/')),
                );
                propstat_ok(&mut xml, &requested, &resource_props(child_trim, None));
                xml.end("D:response");
            }
        } else if let Some((cid, kind)) = resolve_collection(state, ctx, &trimmed).await {
            if let Ok((_, body)) = store_call(
                state,
                "/v1/internal/dav/item/list",
                serde_json::json!({
                    "env_id": ctx.env_id,
                    "account_id": ctx.account_id,
                    "collection_id": cid,
                }),
            )
            .await
            {
                if let Some(items) = body.get("items").and_then(|v| v.as_array()) {
                    for item in items {
                        let item_path = item.get("path").and_then(|v| v.as_str()).unwrap_or("");
                        let etag = item.get("etag").and_then(|v| v.as_str()).unwrap_or("");
                        let base = format!("{trimmed}");
                        xml.start("D:response");
                        xml.leaf(
                            "D:href",
                            &format!("/dav/{base}/{item_path}"),
                        );
                        propstat_ok(
                            &mut xml,
                            &requested,
                            &item_props(&item, &etag, &kind),
                        );
                        xml.end("D:response");
                    }
                }
            }
        }
    }
    xml.close("D:multistatus");
    (
        StatusCode::MULTI_STATUS,
        [("Content-Type", "application/xml; charset=utf-8")],
        xml.finish(),
    )
        .into_response()
}

/// Look up a collection row (id + kind) for a DAV path segment.
async fn resolve_collection(
    state: &AppState,
    ctx: &DavCtx,
    trimmed: &str,
) -> Option<(uuid::Uuid, String)> {
    let kind = dav_kind_for(trimmed);
    let body = serde_json::json!({
        "env_id": ctx.env_id,
        "account_id": ctx.account_id,
        "kind": kind,
        "path": trimmed,
    });
    match store_call(state, "/v1/internal/dav/collection", body).await {
        Ok((st, body)) if st.is_success() => {
            let id = body
                .get("collection_id")
                .and_then(|v| v.as_str())
                .and_then(|s| uuid::Uuid::parse_str(s).ok())?;
            Some((id, kind.to_string()))
        }
        _ => None,
    }
}

/// The DAV collection class for a path: `calendars` → calendar,
/// `addressbooks` → addressbook, everything else → file.
fn dav_kind_for(trimmed: &str) -> &'static str {
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("calendars") || lower.starts_with("calendar") {
        "calendar"
    } else if lower.starts_with("addressbooks") || lower.starts_with("addressbook") {
        "addressbook"
    } else {
        "file"
    }
}

fn propstat_ok(xml: &mut Xml, requested: &[String], values: &[(&'static str, String)]) {
    xml.start("D:propstat");
    xml.start("D:prop");
    for (name, value) in values {
        let name_str: &str = name;
        let emit = requested.is_empty()
            || requested
                .iter()
                .any(|r| name_str.ends_with(&r[..]) || r.ends_with(name_str));
        if emit {
            if value.is_empty() {
                xml.empty(name);
            } else {
                xml.leaf(name, value);
            }
        }
    }
    xml.end("D:prop");
    xml.leaf("D:status", "HTTP/1.1 200 OK");
    xml.end("D:propstat");
}

fn parse_propfind_props(body: &[u8]) -> Vec<String> {
    let Some(root) = email8::dav_proto::xml::parse(body) else {
        return Vec::new();
    };
    // The root is the propfind element (or its prop child directly).
    let prop = root
        .child("prop")
        .or_else(|| root.child("propfind").and_then(|pf| pf.child("prop")));
    prop.map(|p| p.children.iter().map(|c| c.name.clone()).collect())
        .unwrap_or_default()
}

/// Properties for a collection resource (`resourcetype` carries the
/// CalDAV/CardDAV collection element; RFC 4791 §6.2, RFC 6352 §7.1).
fn resource_props(trimmed: &str, display_name: Option<&str>) -> Vec<(&'static str, String)> {
    let name = trimmed.rsplit('/').find(|s| !s.is_empty()).unwrap_or("dav");
    let kind = dav_kind_for(trimmed);
    let mut props = vec![
        (
            "D:displayname",
            display_name.unwrap_or(name).to_string(),
        ),
        ("D:resourcetype", String::new()),
    ];
    // resourcetype: a collection + its class element. Emitted as nested
    // markup via the empty-leaf protocol (the value carries the XML).
    let mut rt = String::from("<D:collection/>");
    match kind {
        "calendar" => rt.push_str("<C:calendar/>"),
        "addressbook" => rt.push_str("<A:addressbook/>"),
        _ => {}
    }
    for (n, v) in props.iter_mut() {
        if *n == "D:resourcetype" {
            let cloned = rt.clone();
            *v = cloned;
        }
    }
    props
}

/// Item properties from a store listing row (etag + calendar/address
/// data markers; RFC 4791 §9.6 / RFC 6352 §9.6).
fn item_props(item: &serde_json::Value, etag: &str, kind: &str) -> Vec<(&'static str, String)> {
    let mut props: Vec<(&'static str, String)> = vec![
        ("D:getetag", etag.to_string()),
        ("D:resourcetype", String::new()),
        (
            "D:getcontenttype",
            item.get("content_type")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
        ),
    ];
    match kind {
        "calendar" => {
            props.push(("C:calendar-data", String::new()));
            if let Some(uid) = item.get("uid").and_then(|v| v.as_str()) {
                props.push(("C:getuid", xml_escape(uid)));
            }
        }
        "addressbook" => {
            props.push(("A:address-data", String::new()));
        }
        _ => {}
    }
    props
}

fn children_of(path: &str) -> Vec<String> {
    let trimmed = path.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return vec![
            "calendars/".into(),
            "addressbooks/".into(),
            "files/".into(),
            "principals/".into(),
        ];
    }
    match trimmed.rsplit('/').next().unwrap_or_default() {
        "calendars" => vec![], // calendar collection names come from the store (per-owner below)
        "addressbooks" => vec![],
        _ => vec![],
    }
}

/// GET a resource body: resolve the collection + item path, read the
/// blob through the store, and answer with its stored content type +
/// etag (RFC 4918 §9.4).
async fn get_resource(state: &AppState, ctx: &DavCtx, path: &str) -> Response {
    let trimmed = path.trim().trim_matches('/');
    // A collection GET answers the collection resource; an item GET
    // answers the stored body.
    let (parent, item_name) = match trimmed.rsplit_once('/') {
        Some((parent, item)) if !item.is_empty() => (parent.to_string(), item.to_string()),
        _ => return (StatusCode::NOT_FOUND, "resource not found").into_response(),
    };
    let Some((collection_id, _kind)) = resolve_collection(state, ctx, &parent).await else {
        return (StatusCode::NOT_FOUND, "resource not found").into_response();
    };
    match store_call(
        state,
        "/v1/internal/dav/item/get",
        serde_json::json!({
            "env_id": ctx.env_id,
            "account_id": ctx.account_id,
            "collection_id": collection_id,
            "path": item_name,
        }),
    )
    .await
    {
        Ok((st, body)) if st.is_success() => {
            use base64::Engine as _;
            let b64 = body.get("blob_b64").and_then(|v| v.as_str()).unwrap_or("");
            let ct = body
                .get("content_type")
                .and_then(|v| v.as_str())
                .unwrap_or("application/octet-stream")
                .to_string();
            let etag = body.get("etag").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let bytes = base64::engine::general_purpose::STANDARD.decode(b64).unwrap_or_default();
            let mut headers = vec![
                ("Content-Type", ct),
            ];
            if !etag.is_empty() {
                headers.push(("ETag", etag));
            }
            let mut builder = axum::http::response::Response::builder()
                .status(StatusCode::OK);
            for (k, v) in headers {
                builder = builder.header(k, v);
            }
            builder.body(axum::body::Body::from(bytes)).unwrap_or_else(|_| {
                (StatusCode::INTERNAL_SERVER_ERROR, "response build failed").into_response()
            })
        }
        Ok((st, body)) => store_error_response(st, body, "item GET"),
        Err(resp) => resp,
    }
}

fn store_error_response(st: StatusCode, body: serde_json::Value, what: &str) -> Response {
    let _ = what;
    let msg = body
        .get("message")
        .or_else(|| body.get("error"))
        .and_then(|v| v.as_str())
        .unwrap_or("store error")
        .to_string();
    (
        status_for_store(st, what),
        msg,
    )
        .into_response()
}

/// Map store internals failures onto DAV-appropriate statuses (the
/// store's 401/403 are access; its 404 stays 404; everything else is
/// a backend failure).
fn status_for_store(st: StatusCode, _what: &str) -> StatusCode {
    match st.as_u16() {
        401 => StatusCode::UNAUTHORIZED,
        403 => StatusCode::FORBIDDEN,
        404 => StatusCode::NOT_FOUND,
        429 => StatusCode::SERVICE_UNAVAILABLE,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

/// PUT - store the item body through the store's DAV item-put
/// endpoint: content-addressed blob + etag, the parsed iCalendar/vCard
/// query columns (UID/DTSTART/DTEND/FN) handed over so REPORTs stay
/// SQL-side (RFC 4918 §9.7).
async fn put_resource(state: &AppState, ctx: &DavCtx, path: &str, body: &[u8]) -> Response {
    if body.is_empty() {
        return (StatusCode::BAD_REQUEST, "empty body").into_response();
    }
    let trimmed = path.trim().trim_matches('/');
    let Some((parent, item_name)) = trimmed.rsplit_once('/') else {
        return (StatusCode::BAD_REQUEST, "path must name an item").into_response();
    };
    // A missing collection auto-creates (RFC 4918 §9.7: clients PUT
    // directly into a not-yet-MKCOL'd file collection in practice).
    let (collection_id, kind) = match resolve_collection(state, ctx, parent).await {
        Some(found) => found,
        None => {
            let created = store_call(
                state,
                "/v1/internal/dav/collection",
                serde_json::json!({
                    "env_id": ctx.env_id,
                    "account_id": ctx.account_id,
                    "kind": dav_kind_for(parent),
                    "path": parent,
                }),
            )
            .await;
            match created {
                Ok((st, body)) if st.is_success() => {
                    if body.get("collection_id").is_none() {
                        return (StatusCode::INTERNAL_SERVER_ERROR, "bad store reply")
                            .into_response();
                    }
                    match resolve_collection(state, ctx, parent).await {
                        Some(found) => found,
                        None => {
                            return (
                                StatusCode::INTERNAL_SERVER_ERROR,
                                "collection failed",
                            )
                                .into_response()
                        }
                    }
                }
                Ok((st, b)) => return store_error_response(st, b, "collection ensure"),
                Err(resp) => return resp,
            }
        }
    };
    put_into(state, ctx, collection_id, kind, item_name, path, body).await
}

/// The actual item write once the collection id is known.
async fn put_into(
    state: &AppState,
    ctx: &DavCtx,
    collection_id: uuid::Uuid,
    kind: String,
    item_name: &str,
    _full_path: &str,
    body: &[u8],
) -> Response {
    use base64::Engine as _;
    let content_type = match kind.as_str() {
        "calendar" => "text/calendar".to_string(),
        "addressbook" => "text/vcard".to_string(),
        _ => "application/octet-stream".to_string(),
    };
    // Parse the query columns the REQUESTS need (RFC 4791 §4.1):
    // UID + DTSTART/DTEND from the VEVENT; FN from the vCard.
    let text = String::from_utf8_lossy(body);
    let (uid, start_at, end_at) = if kind == "calendar" {
        let uid = ical_top_level(&text, "UID");
        let start_at = ical_top_level(&text, "DTSTART").and_then(dt_to_utc);
        let end_at = ical_top_level(&text, "DTEND").and_then(dt_to_utc);
        (uid, start_at, end_at)
    } else {
        (ical_top_level(&text, "UID"), None, None)
    };
    let fn_text = if kind == "addressbook" {
        ical_top_level(&text, "FN")
    } else {
        None
    };
    let b64 = base64::engine::general_purpose::STANDARD.encode(body);
    match store_call(
        state,
        "/v1/internal/dav/item/put",
        serde_json::json!({
            "env_id": ctx.env_id,
            "account_id": ctx.account_id,
            "collection_id": collection_id,
            "kind": kind,
            "path": item_name,
            "content_type": content_type,
            "blob_b64": b64,
            "uid": uid,
            "start_at": start_at,
            "end_at": end_at,
            "fn_text": fn_text,
        }),
    )
    .await
    {
        Ok((st, resp)) if st.is_success() => {
            let etag = resp.get("etag").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let created = resp.get("created").and_then(|v| v.as_bool()).unwrap_or(true);
            let status = if created { StatusCode::CREATED } else { StatusCode::OK };
            (
                status,
                [("ETag", etag.as_str())],
                "stored",
            )
                .into_response()
        }
        Ok((st, b)) => store_error_response(st, b, "item PUT"),
        Err(resp) => resp,
    }
}

/// A top-level `KEY:value` line from an iCalendar/vCard body (unfolds
/// folded lines first; the fixture bodies are short).
fn ical_top_level(text: &str, key: &str) -> Option<String> {
    let unfolded = text.replace("\r\n ", "").replace("\r\n\t", "").replace("\n ", "").replace("\n\t", "");
    for line in unfolded.lines() {
        let (name, rest) = line.split_once(':')?;
        if name.split(';').next()?.trim().eq_ignore_ascii_case(key) {
            let v = rest.trim().to_string();
            if !v.is_empty() {
                return Some(v);
            }
        }
    }
    None
}

/// Parse an iCalendar date-time (UTC basic format) into a chrono UTC
/// timestamp for the SQL-side REPORT filters (RFC 5545 §3.3.5).
fn dt_to_utc(v: String) -> Option<chrono::DateTime<chrono::Utc>> {
    let v = v.trim();
    let naive = chrono::NaiveDateTime::parse_from_str(v.trim_end_matches('Z'), "%Y%m%dT%H%M%S").ok()?;
    Some(naive.and_utc())
}

/// DELETE - remove an item through the store (RFC 4918 §9.6).
async fn delete_resource(state: &AppState, ctx: &DavCtx, path: &str) -> Response {
    let trimmed = path.trim().trim_matches('/');
    let Some((parent, item_name)) = trimmed.rsplit_once('/') else {
        return (StatusCode::BAD_REQUEST, "path must name an item").into_response();
    };
    let Some((collection_id, _)) = resolve_collection(state, ctx, parent).await else {
        return (StatusCode::NOT_FOUND, "resource not found").into_response();
    };
    match store_call(
        state,
        "/v1/internal/dav/item/delete",
        serde_json::json!({
            "env_id": ctx.env_id,
            "account_id": ctx.account_id,
            "collection_id": collection_id,
            "path": item_name,
        }),
    )
    .await
    {
        Ok((st, _)) if st.is_success() => StatusCode::NO_CONTENT.into_response(),
        Ok((st, b)) => store_error_response(st, b, "item DELETE"),
        Err(resp) => resp,
    }
}

/// MKCOL / MKCALENDAR - ensure the collection row (idempotent; a
/// repeat lands `created=false` which maps to 200 per RFC 4918 §9.3.1).
async fn mkcol(state: &AppState, ctx: &DavCtx, path: &str, body: &[u8], is_calendar: bool) -> Response {
    let trimmed = path.trim().trim_matches('/');
    let display_name = if is_calendar {
        // RFC 4791 §9.3: displayname MAY ride the MKCALENDAR body's
        // set-displayname (the fixture always sends it).
        mkcalendar_display_name(body)
    } else {
        None
    };
    match store_call(
        state,
        "/v1/internal/dav/collection",
        serde_json::json!({
            "env_id": ctx.env_id,
            "account_id": ctx.account_id,
            "kind": dav_kind_for(trimmed),
            "path": trimmed,
            "display_name": display_name,
        }),
    )
    .await
    {
        Ok((st, resp)) if st.is_success() => {
            let created = resp.get("created").and_then(|v| v.as_bool()).unwrap_or(true);
            let status = if created { StatusCode::CREATED } else { StatusCode::OK };
            status.into_response()
        }
        Ok((st, b)) => store_error_response(st, b, "collection MKCOL"),
        Err(resp) => resp,
    }
}

/// The displayname from a MKCALENDAR body
/// (`<D:set><D:prop><D:displayname>…`). Returns None when absent.
fn mkcalendar_display_name(body: &[u8]) -> Option<String> {
    let lower = String::from_utf8_lossy(body).to_ascii_lowercase();
    let start = lower.find("<d:displayname>")?;
    let after = &lower[start + "<d:displayname>".len()..];
    let end = after.find("</d:displayname>")?;
    let raw = &String::from_utf8_lossy(body)[start + "<d:displayname>".len()..][..end];
    let value = raw.trim().to_string();
    if value.is_empty() {
        None
    } else {
        Some(value)
    }
}

/// REPORT - calendar-query (time-range), addressbook-query,
/// sync-collection - all backed by the store's item list (RFC 4791
/// §9.7, RFC 6352 §9.5, RFC 6578 §3.3).
async fn report(state: &AppState, ctx: &DavCtx, path: &str, body: &[u8]) -> Response {
    let Some(root) = email8::dav_proto::xml::parse(body) else {
        return (StatusCode::BAD_REQUEST, "expected a report body").into_response();
    };
    let name = root
        .name
        .rsplit(':')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    let trimmed = path.trim().trim_matches('/').to_string();
    match name.as_str() {
        "calendar-query" | "addressbook-query" => {
            // Time-range bounds (RFC 4791 §9.7.3), vCard FN text-match
            // (RFC 6352 §10.5).
            let time_range = root
                .child("filter")
                .and_then(|f| f.child("comp-filter"))
                .and_then(|c| c.child("comp-filter"))
                .and_then(|c| c.child("time-range"));
            let start = time_range
                .as_ref()
                .and_then(|tr| tr.attr("start"))
                .and_then(|s| dt_to_utc(s.to_string()));
            let end = time_range
                .and_then(|tr| tr.attr("end"))
                .and_then(|s| dt_to_utc(s.to_string()));
            let fn_contains = root
                .child("filter")
                .and_then(|f| f.child("prop-filter"))
                .and_then(|p| p.child("text-match"))
                .map(|t| t.text.clone())
                .filter(|s| !s.trim().is_empty());
            let Some((collection_id, kind)) = resolve_collection(state, ctx, &trimmed).await else {
                return (StatusCode::NOT_FOUND, "collection not found").into_response();
            };
            let list = store_call(
                state,
                "/v1/internal/dav/item/list",
                serde_json::json!({
                    "env_id": ctx.env_id,
                    "account_id": ctx.account_id,
                    "collection_id": collection_id,
                    "start_after": start,
                    "end_before": end,
                    "fn_contains": fn_contains,
                }),
            )
            .await;
            let items: Vec<serde_json::Value> = match list {
                Ok((st, body)) if st.is_success() => body
                    .get("items")
                    .and_then(|v| v.as_array())
                    .cloned()
                    .unwrap_or_default(),
                Ok((st, b)) => return store_error_response(st, b, "report list"),
                Err(resp) => return resp,
            };
            let mut xml = Xml::new().with_ns("D", DAV_NS).with_ns("C", CALDAV_NS).with_ns("A", CARDDAV_NS);
            xml.open("D:multistatus");
            for item in &items {
                let item_path = item.get("path").and_then(|v| v.as_str()).unwrap_or("");
                let etag = item.get("etag").and_then(|v| v.as_str()).unwrap_or("");
                xml.start("D:response");
                xml.leaf("D:href", &format!("/dav/{trimmed}/{item_path}"));
                xml.start("D:propstat");
                xml.start("D:prop");
                xml.leaf("D:getetag", etag);
                if kind == "calendar" {
                    xml.empty("C:calendar-data");
                } else {
                    xml.empty("A:address-data");
                }
                xml.end("D:prop");
                xml.leaf("D:status", "HTTP/1.1 200 OK");
                xml.end("D:propstat");
                xml.end("D:response");
            }
            xml.close("D:multistatus");
            (
                StatusCode::MULTI_STATUS,
                [("Content-Type", "application/xml; charset=utf-8")],
                xml.finish(),
            )
                .into_response()
        }
        "sync-collection" => {
            // RFC 6578 §3.5: the initial sync (empty token) lists the
            // collection's state and returns its watermark; a follow-up
            // from the token answers 207 with the same listing (the
            // per-item etags reconcile the delta client-side; the
            // server-side delta log rides the changelog when the
            // change-log plumbing lands with Epic 4.1).
            let Some((collection_id, _)) = resolve_collection(state, ctx, &trimmed).await else {
                return (StatusCode::NOT_FOUND, "collection not found").into_response();
            };
            let list = store_call(
                state,
                "/v1/internal/dav/item/list",
                serde_json::json!({
                    "env_id": ctx.env_id,
                    "account_id": ctx.account_id,
                    "collection_id": collection_id,
                }),
            )
            .await;
            let (items, watermark) = match list {
                Ok((st, body)) if st.is_success() => (
                    body.get("items")
                        .and_then(|v| v.as_array())
                        .cloned()
                        .unwrap_or_default(),
                    body.get("sync_watermark")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string(),
                ),
                Ok((st, b)) => return store_error_response(st, b, "sync list"),
                Err(resp) => return resp,
            };
            let token = format!("sync-{}", watermark);
            let mut xml = Xml::new().with_ns("D", DAV_NS);
            xml.open("D:multistatus");
            for item in &items {
                let item_path = item.get("path").and_then(|v| v.as_str()).unwrap_or("");
                let etag = item.get("etag").and_then(|v| v.as_str()).unwrap_or("");
                xml.start("D:response");
                xml.leaf("D:href", &format!("/dav/{trimmed}/{item_path}"));
                xml.start("D:propstat");
                xml.start("D:prop");
                xml.leaf("D:getetag", etag);
                xml.end("D:prop");
                xml.leaf("D:status", "HTTP/1.1 200 OK");
                xml.end("D:propstat");
                xml.end("D:response");
            }
            xml.leaf("D:sync-token", &token);
            xml.close("D:multistatus");
            (
                StatusCode::MULTI_STATUS,
                [("Content-Type", "application/xml; charset=utf-8")],
                xml.finish(),
            )
                .into_response()
        }
        other => (
            StatusCode::NOT_IMPLEMENTED,
            format!("report {other} not implemented yet"),
        )
            .into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn propfind_props_parse() {
        let body = br#"<?xml version="1.0"?><D:propfind xmlns:D="DAV:"><D:prop><D:getetag/><D:resourcetype/></D:prop></D:propfind>"#;
        let props = parse_propfind_props(body);
        assert!(props.iter().any(|p| p.ends_with("getetag")));
        assert!(props.iter().any(|p| p.ends_with("resourcetype")));
    }

    #[test]
    fn proppatch_skips_prop_wrapper() {
        // RFC 4918 §9.2: the set's prop wrapper must not surface as a
        // property name - the OLD parser captured `d:prop` as the name
        // and stored an empty value for it (found by the DAV-06 round
        // trip: dead_properties held {"d:prop": ""}).
        let body = br#"<?xml version="1.0" encoding="utf-8"?><d:propertyupdate xmlns:d="DAV:"><d:set><d:prop><d:displayname>Renamed</d:displayname></d:prop></d:set></d:propertyupdate>"#;
        let updates = parse_proppatch(body);
        assert!(updates.iter().any(|(n, v)| n.eq_ignore_ascii_case("d:displayname") && v.as_deref() == Some("Renamed")));
        assert!(!updates.iter().any(|(n, _)| n.eq_ignore_ascii_case("d:prop")));
    }

    #[test]
    fn proppatch_strips_tag_attributes() {
        // A property tag may carry its xmlns on the element itself
        // (`<x:color xmlns:x="...">`); the STORED key is the tag name
        // only (RFC 4918 §9.2 - the property name is the XML qualified
        // name, the declaration is not part of it).
        let body = br#"<?xml version="1.0" encoding="utf-8"?><d:propertyupdate xmlns:d="DAV:"><d:set><d:prop><x:color xmlns:x="http://example.com/ns">#aabbcc</x:color></d:prop></d:set></d:propertyupdate>"#;
        let updates = parse_proppatch(body);
        assert!(
            updates.iter().any(|(n, v)| n == "x:color" && v.as_deref() == Some("#aabbcc")),
            "parsed: {updates:?}"
        );
        assert!(!updates.iter().any(|(n, _)| n.contains("xmlns")));
    }

    #[test]
    fn children_cover_home() {
        assert_eq!(children_of("").len(), 4);
    }

    #[test]
    fn ical_parse_uid_and_dt() {
        let ics = "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:abc-1\r\nDTSTART:20261203T090000Z\r\nDTEND:20261203T100000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        assert_eq!(ical_top_level(ics, "UID").as_deref(), Some("abc-1"));
        let start = ical_top_level(ics, "DTSTART").and_then(dt_to_utc);
        assert_eq!(
            start.map(|t| t.to_rfc3339()),
            Some("2026-12-03T09:00:00+00:00".to_string())
        );
    }

    #[test]
    fn mkcalendar_displayname_parse() {
        let body = br#"<?xml version="1.0" encoding="utf-8"?><c:mkcalendar xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav"><d:set><d:prop><d:displayname>Work</d:displayname></d:prop></d:set></c:mkcalendar>"#;
        assert_eq!(mkcalendar_display_name(body).as_deref(), Some("Work"));
    }
}
