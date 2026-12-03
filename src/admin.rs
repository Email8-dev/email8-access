// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Email8:Access
// SPDX-License-Identifier: Apache-2.0

//! Email8:Access admin - the SDUI pages the service's registration
//! declares (`imap`, `sieve`) plus their data endpoints. Access owns no
//! tables (single-writer rule, `sql/init.sql`), so both pages read the
//! mail data the service proxies: mailboxes for the IMAP viewer and the
//! Sieve script registry for the ManageSieve viewer. Every handler
//! enforces the §5.1 hardening: `target_env_id` REQUIRED, RLS context
//! stamped on the same connection, explicit `WHERE env_id` clauses.

use axum::{
    extract::{Query, State},
    http::{HeaderMap, StatusCode},
    Json,
};
use sentin8::sdui::page::*;
use sentin8::sdui::policy_pages::AdminDataRows;
use sentin8::sdui::response::AdminUiResponse;
use sentin8::sdui::widget::*;
use uuid::Uuid;

use crate::server::AppState;

#[derive(Debug, serde::Deserialize, utoipa::IntoParams, utoipa::ToSchema)]
pub struct AdminQuery {
    /// REQUIRED - the env being administered (§5.1 hardening).
    pub target_env_id: Option<Uuid>,
}

/// `GET /v1/admin/ui/{page}` - SDUI definitions.
#[utoipa::path(
    get,
    path = "/v1/admin/ui/{page}",
    params(("page" = String, Path, description = "SDUI page name (imap, sieve)")),
    responses(
        (status = 200, description = "SDUI page definition", body = AdminUiResponse),
        (status = 403, description = "Policy deny"),
        (status = 404, description = "Unknown page"),
    ),
    security(("email8:admin:users" = [])),
    tag = "admin-ui",
)]
pub async fn get_admin_ui(
    State(state): State<AppState>,
    headers: HeaderMap,
    axum::extract::Path(page): axum::extract::Path<String>,
) -> Result<Json<AdminUiResponse>, (StatusCode, String)> {
    let a = sentin8::shell::verify_token(&state.core.config, &headers).await?;
    sentin8::shell::policy::require(
        &state.core.admin.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("email8:admin:users"),
    )
    .await?;

    let page_def = match page.as_str() {
        "imap" => imap_page(),
        "sieve" => sieve_page(),
        _ => {
            return Err((
                StatusCode::NOT_FOUND,
                format!("Unknown admin UI page: {page}"),
            ))
        }
    };
    Ok(Json(AdminUiResponse::page(page_def)))
}

/// `POST /v1/admin/{page}` - data endpoints.
#[utoipa::path(
    post,
    path = "/v1/admin/{page}",
    params(
        ("page" = String, Path, description = "Admin page id: imap|sieve"),
        ("target_env_id" = Option<Uuid>, Query, description = "REQUIRED target env"),
    ),
    responses(
        (status = 200, description = "Page data", body = AdminDataRows),
        (status = 400, description = "Missing target_env_id"),
        (status = 403, description = "Missing email8 admin scope"),
        (status = 404, description = "Unknown page"),
    ),
    tag = "email8-access",
)]
pub async fn admin_data(
    State(state): State<AppState>,
    headers: HeaderMap,
    axum::extract::Path(page): axum::extract::Path<String>,
    Query(q): Query<AdminQuery>,
) -> Result<Json<AdminDataRows>, (StatusCode, String)> {
    let env_id = q
        .target_env_id
        .ok_or((StatusCode::BAD_REQUEST, "missing target_env_id".into()))?;
    let a = sentin8::shell::verify_token(&state.core.config, &headers).await?;
    // The mailbox/Sieve registry write actions govern the read surfaces -
    // the scope-mirror mirrors both from the vertical admin scopes.
    let action = match page.as_str() {
        "imap" => "email8:mail:read",
        "sieve" => "email8:sieve:manage",
        other => {
            return Err((
                StatusCode::NOT_FOUND,
                format!("Unknown admin data page: {other}"),
            ))
        }
    };
    sentin8::shell::policy::require(
        &state.core.admin.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new(action),
    )
    .await?;

    // explicit transaction - the context stamp is transaction-local and
    // would evaporate before the queries on an autocommit connection.
    let mut tx = state.pool.begin().await.map_err(err_db)?;
    let _ = sqlx::query("SELECT sentin8_set_tenant_context($1)")
        .bind(env_id)
        .execute(&mut *tx)
        .await;

    let result = match page.as_str() {
        // Mailbox inventory per account - what the IMAP surface serves
        // (LIST/SELECT data the sessions read from the store).
        "imap" => {
            use sqlx::Row;
            let rows = sqlx::query(
                "SELECT p.display_name, m.name, m.is_subscribed, \
                        COUNT(em.email_id) AS messages \
                 FROM email8.mailboxes m \
                 JOIN email8.principals p ON p.id = m.account_id \
                 LEFT JOIN email8.email_mailboxes em ON em.mailbox_id = m.id \
                 WHERE m.env_id = $1 AND p.env_id = $1 \
                 GROUP BY p.display_name, m.name, m.is_subscribed \
                 ORDER BY p.display_name, m.name LIMIT 200",
            )
            .bind(env_id)
            .fetch_all(&mut *tx)
            .await
            .map_err(err_db)?;
            let items: Vec<serde_json::Value> = rows
                .iter()
                .map(|r| {
                    serde_json::json!({
                        "owner": r.get::<Option<String>, _>("display_name"),
                        "mailbox": r.get::<String, _>("name"),
                        "subscribed": r.get::<bool, _>("is_subscribed"),
                        "messages": r.get::<i64, _>("messages"),
                    })
                })
                .collect();
            Ok(Json(AdminDataRows::Items { items }))
        }
        // The Sieve script registry - name, owner, size, active flag.
        "sieve" => {
            use sqlx::Row;
            let rows = sqlx::query(
                "SELECT p.display_name, s.name, s.is_active, s.size, s.created_at \
                 FROM email8.sieve_scripts s \
                 JOIN email8.principals p ON p.id = s.account_id \
                 WHERE s.env_id = $1 AND p.env_id = $1 \
                 ORDER BY p.display_name, s.name LIMIT 200",
            )
            .bind(env_id)
            .fetch_all(&mut *tx)
            .await
            .map_err(err_db)?;
            let items: Vec<serde_json::Value> = rows
                .iter()
                .map(|r| {
                    serde_json::json!({
                        "owner": r.get::<Option<String>, _>("display_name"),
                        "name": r.get::<String, _>("name"),
                        "is_active": r.get::<bool, _>("is_active"),
                        "size": r.get::<i64, _>("size"),
                        "created_at": r.get::<chrono::DateTime<chrono::Utc>, _>("created_at"),
                    })
                })
                .collect();
            Ok(Json(AdminDataRows::Items { items }))
        }
        _ => {
            let _ = tx.commit().await;
            return Err((
                StatusCode::NOT_FOUND,
                format!("Unknown admin data page: {page}"),
            ));
        }
    };
    tx.commit().await.map_err(err_db)?;
    result
}

fn imap_page() -> AdminUiPage {
    AdminPage::new("IMAP Mailboxes")
        .widget(SduiWidget::DataTable(WidgetDataTable {
            columns: vec![
                WidgetDataTableColumn {
                    key: "owner".into(),
                    label: "Owner".into(),
                    sortable: true,
                    width: None,
                    format: None,
                },
                WidgetDataTableColumn {
                    key: "mailbox".into(),
                    label: "Mailbox".into(),
                    sortable: true,
                    width: None,
                    format: None,
                },
                WidgetDataTableColumn {
                    key: "subscribed".into(),
                    label: "Subscribed".into(),
                    sortable: false,
                    width: None,
                    format: None,
                },
                WidgetDataTableColumn {
                    key: "messages".into(),
                    label: "Messages".into(),
                    sortable: true,
                    width: None,
                    format: None,
                },
            ],
            data_endpoint: "/imap".into(),
            sortable: true,
            filterable: false,
            page_size: 50,
            empty_message: Some("No mailboxes provisioned".into()),
            row_link: None,
            row_actions: vec![],
        }))
        .build()
}

fn sieve_page() -> AdminUiPage {
    AdminPage::new("Sieve Scripts")
        .widget(SduiWidget::DataTable(WidgetDataTable {
            columns: vec![
                WidgetDataTableColumn {
                    key: "owner".into(),
                    label: "Owner".into(),
                    sortable: true,
                    width: None,
                    format: None,
                },
                WidgetDataTableColumn {
                    key: "name".into(),
                    label: "Script".into(),
                    sortable: true,
                    width: None,
                    format: None,
                },
                WidgetDataTableColumn {
                    key: "is_active".into(),
                    label: "Active".into(),
                    sortable: false,
                    width: None,
                    format: None,
                },
                WidgetDataTableColumn {
                    key: "size".into(),
                    label: "Size".into(),
                    sortable: true,
                    width: None,
                    format: None,
                },
                WidgetDataTableColumn {
                    key: "created_at".into(),
                    label: "Created".into(),
                    sortable: true,
                    width: None,
                    format: Some("date".into()),
                },
            ],
            data_endpoint: "/sieve".into(),
            sortable: false,
            filterable: false,
            page_size: 50,
            empty_message: Some("No scripts uploaded".into()),
            row_link: None,
            row_actions: vec![],
        }))
        .build()
}

fn err_db(e: sqlx::Error) -> (StatusCode, String) {
    tracing::error!(error = %e, "email8:access: admin database error");
    (StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
}
