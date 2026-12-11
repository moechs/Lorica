// Copyright 2026 Rwx-G (Lorica)
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! WAF security events API for the management dashboard.

use axum::extract::{Extension, Query};
use axum::Json;
use serde::{Deserialize, Serialize};

use crate::db::{db_blocking, log_db_blocking};
use crate::error::{json_data, ApiError};
use crate::middleware::auth::Session;
use crate::server::AppState;
use lorica_waf::WafEvent;

/// The deepest one WAF-event read reaches, whatever `?limit=` asks for.
///
/// Public for the same reason as [`crate::logs::LOGS_QUERY_MAX_ROWS`]:
/// a surface paging over this source cannot reach a row past it, and
/// [`crate::automation::read`] refuses such an offset with a 400 naming
/// the depth rather than answering an empty page.
pub const WAF_EVENTS_MAX_ROWS: usize = 500;

/// Query parameters for the WAF events endpoint.
#[derive(Debug, Deserialize)]
pub struct WafEventsQuery {
    /// Maximum number of events to return (default 50).
    pub limit: Option<usize>,
    /// Filter by category (e.g. "sql_injection", "xss").
    pub category: Option<String>,
}

/// JSON envelope returned by the WAF events endpoint, including the engine's loaded rule count.
#[derive(Debug, Serialize)]
struct WafEventsResponse {
    events: Vec<WafEvent>,
    total: usize,
    rule_count: usize,
}

/// The window `total_1h` and `by_category_1h` count over.
const LAST_HOUR: std::time::Duration = std::time::Duration::from_secs(3600);

/// The window `total_24h` counts over: the longest the engine's
/// per-minute counters answer, so the no-log-store path never clamps it
/// to a shorter one.
const LAST_DAY: std::time::Duration = lorica_waf::engine::LONGEST_EVENT_WINDOW;

/// How old the persistent counters `GET /api/v1/waf/stats` answers may
/// be. The aggregates include whole-table passes under the log store's
/// one connection, which the access-log writer and the audit drain wait
/// on, and every open Security page polls them: within this age the
/// answer already computed is reused, so the table is scanned at most
/// once per this window however many dashboards are open. A clear
/// drops the cached answer.
pub const DASHBOARD_WAF_STATS_MAX_AGE: std::time::Duration = std::time::Duration::from_secs(30);

/// Where the events `total_events` and `by_category` count are held.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum StoredIn {
    /// The `waf_events` table, capped by `waf_event_retention`.
    LogStore,
    /// No log store: the engine's ring of the most recent events this
    /// process has seen since it started.
    Memory,
    /// Neither is wired: nothing is held.
    None,
}

/// JSON body of `GET /api/v1/waf/stats`.
///
/// `total_events` and `by_category` describe what is held, and
/// `stored_in` says where. The windowed counts are exact over their
/// window in every case.
#[derive(Debug, Serialize)]
struct WafStatsResponse {
    total_events: u64,
    total_24h: u64,
    total_1h: u64,
    rule_count: usize,
    by_category: Vec<CategoryCount>,
    by_category_1h: Vec<CategoryCount>,
    stored_in: StoredIn,
}

#[derive(Debug, Serialize)]
struct CategoryCount {
    category: String,
    count: u64,
}

fn category_counts(pairs: Vec<(String, u64)>) -> Vec<CategoryCount> {
    pairs
        .into_iter()
        .map(|(category, count)| CategoryCount { category, count })
        .collect()
}

/// GET /api/v1/waf/events - list recent WAF events
pub async fn get_waf_events(
    Extension(state): Extension<AppState>,
    Query(params): Query<WafEventsQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let limit = params.limit.unwrap_or(50).min(WAF_EVENTS_MAX_ROWS);
    let rule_count = state.waf_rule_count.unwrap_or(0);

    // Read from persistent store if available, fall back to in-memory buffer.
    // When a category filter is specified, it is applied at the SQL level for
    // the persistent store (so LIMIT applies to the filtered set), and
    // post-query for the in-memory fallback.
    let events = if let Some(ref store) = state.log_store {
        // Off the tokio worker (audit M-7 / backlog #23).
        let category = params.category.clone();
        log_db_blocking(store, move |s| {
            s.list_waf_events(limit, category.as_deref())
        })
        .await?
    } else if let Some(ref waf_buffer) = state.waf_event_buffer {
        let buf = waf_buffer.lock();
        let iter = buf.iter().rev();
        if let Some(ref cat) = params.category {
            iter.filter(|e| e.category.as_str() == cat.as_str())
                .take(limit)
                .cloned()
                .collect()
        } else {
            iter.take(limit).cloned().collect()
        }
    } else {
        vec![]
    };

    let total = events.len();
    Ok(json_data(WafEventsResponse {
        events,
        total,
        rule_count,
    }))
}

/// GET /api/v1/waf/stats - WAF statistics summary.
///
/// Aggregated at the SQL level via `COUNT(*)` + `GROUP BY category`
/// so the dashboard counter reflects the actual table size (up to
/// the configured `enforce_waf_retention` budget). The previous
/// implementation loaded up to 10 000 rows into memory and returned
/// `events.len()`, capping the counter at 10 000 once the retention
/// window exceeded that. `total_1h` and `by_category_1h` are the
/// rolling last hour the dashboard leads with. The persistent counters
/// are up to [`DASHBOARD_WAF_STATS_MAX_AGE`] old.
pub async fn get_waf_stats(
    Extension(state): Extension<AppState>,
) -> Result<Json<serde_json::Value>, ApiError> {
    waf_stats(&state, Some(DASHBOARD_WAF_STATS_MAX_AGE)).await
}

/// The answer [`get_waf_stats`] gives, with the persistent aggregates
/// reused while younger than `max_age` when one is given
/// ([`crate::log_store::LogStore::waf_event_stats_within`]) and
/// recomputed on every call otherwise.
///
/// # Errors
///
/// `Internal` when the blocking task could not be joined; a query
/// error answers empty counters, as it always has.
pub(crate) async fn waf_stats(
    state: &AppState,
    max_age: Option<std::time::Duration>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let rule_count = state.waf_rule_count.unwrap_or(0);

    // Read from persistent store if available, fall back to in-memory buffer
    let (stats, stored_in) = if let Some(ref store) = state.log_store {
        // Off the tokio worker. COUNT(*) + GROUP BY scan the whole
        // waf_events table, which `waf_event_retention` caps.
        // The query Result is passed through untouched so a query
        // error still answers empty stats; only a join failure is a
        // hard error, as before.
        let stats = log_db_blocking(store, move |s| {
            Ok(match max_age {
                Some(max_age) => s.waf_event_stats_within(max_age),
                None => s.waf_event_stats(),
            })
        })
        .await?;
        (stats.unwrap_or_default(), StoredIn::LogStore)
    } else if let Some(ref waf_buffer) = state.waf_event_buffer {
        let (total, by_category) = {
            let buf = waf_buffer.lock();
            let mut counts = std::collections::HashMap::new();
            for event in buf.iter() {
                *counts
                    .entry(event.category.as_str().to_string())
                    .or_insert(0u64) += 1;
            }
            let mut by_category: Vec<(String, u64)> = counts.into_iter().collect();
            by_category.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            (buf.len() as u64, by_category)
        };
        // The windows come from the engine's per-minute counters, not
        // from the ring: the ring drops its oldest events past a few
        // hundred, and a count taken from it reads as the ring's size
        // during exactly the bursts an operator wants to see.
        let (day, hour) = match state.waf_engine {
            Some(ref engine) => (
                engine.event_counts_within(LAST_DAY),
                engine.event_counts_within(LAST_HOUR),
            ),
            None => Default::default(),
        };
        let stats = crate::log_store::WafEventStats {
            total,
            total_24h: day.total,
            total_1h: hour.total,
            by_category,
            by_category_1h: hour.by_category,
        };
        (stats, StoredIn::Memory)
    } else {
        (crate::log_store::WafEventStats::default(), StoredIn::None)
    };

    Ok(json_data(WafStatsResponse {
        total_events: stats.total,
        total_24h: stats.total_24h,
        total_1h: stats.total_1h,
        rule_count,
        by_category: category_counts(stats.by_category),
        by_category_1h: category_counts(stats.by_category_1h),
        stored_in,
    }))
}

/// GET /api/v1/waf/rules - list all WAF rules with enabled/disabled status,
/// and every category an event can carry (what the events filter offers)
pub async fn get_waf_rules(
    Extension(state): Extension<AppState>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let rules = if let Some(ref engine) = state.waf_engine {
        engine.list_rules()
    } else {
        vec![]
    };
    let total = rules.len();
    let enabled = rules.iter().filter(|r| r.enabled).count();
    let categories: Vec<&str> = lorica_waf::RuleCategory::ALL
        .iter()
        .map(lorica_waf::RuleCategory::as_str)
        .collect();
    Ok(json_data(serde_json::json!({
        "rules": rules,
        "total": total,
        "enabled": enabled,
        "categories": categories,
    })))
}

/// JSON body for toggling a WAF rule on or off.
#[derive(Debug, Deserialize)]
pub struct RuleToggleRequest {
    /// Desired rule state (`true` = enabled).
    pub enabled: bool,
}

/// PUT /api/v1/waf/rules/:id - enable or disable a specific rule
///
/// The store is written first and the engine only once it holds: the
/// workers, the next restart and a follower all read the store, so a
/// toggle the store refused must not show as applied here.
pub async fn toggle_waf_rule(
    connect_info: crate::audit::ClientConnectInfo,
    headers: http::HeaderMap,
    Extension(state): Extension<AppState>,
    Extension(session): Extension<Session>,
    axum::extract::Path(rule_id): axum::extract::Path<u32>,
    Json(body): Json<RuleToggleRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let engine = state
        .waf_engine
        .as_ref()
        .ok_or_else(|| ApiError::BadRequest("WAF engine not initialized".into()))?;

    if !engine.list_rules().iter().any(|r| r.id == rule_id) {
        return Err(ApiError::NotFound(format!("rule {rule_id} not found")));
    }
    let mut disabled_ids = engine.disabled_rule_ids();
    disabled_ids.retain(|id| *id != rule_id);
    if !body.enabled {
        disabled_ids.push(rule_id);
    }
    db_blocking(&state.store, move |store| {
        store.save_waf_disabled_rules(&disabled_ids)
    })
    .await?;
    if body.enabled {
        engine.enable_rule(rule_id);
    } else {
        engine.disable_rule(rule_id);
    }

    state.notify_config_changed();

    let payload = serde_json::json!({
        "rule_id": rule_id,
        "enabled": body.enabled,
    });
    let audit_ctx = crate::audit::AuditContext::new(&session, connect_info.as_ref(), &headers);
    crate::audit::record(
        &state,
        &audit_ctx,
        "waf.rule_toggle",
        ("waf_rule", &rule_id.to_string()),
        None,
        Some(&payload),
    )
    .await;

    Ok(json_data(payload))
}

/// DELETE /api/v1/waf/events - clear WAF event buffer
pub async fn clear_waf_events(
    connect_info: crate::audit::ClientConnectInfo,
    headers: http::HeaderMap,
    Extension(state): Extension<AppState>,
    Extension(session): Extension<Session>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if let Some(ref engine) = state.waf_engine {
        engine.clear_events();
    }
    if let Some(ref waf_buffer) = state.waf_event_buffer {
        let mut buf = waf_buffer.lock();
        buf.clear();
    }
    if let Some(ref store) = state.log_store {
        // Drain queued WAF events before the wipe so in-flight rows
        // cannot land right after the DELETE (backlog #24 barrier).
        if let Some(ref writer) = state.log_writer {
            let _ = writer.flush().await;
        }
        log_db_blocking(store, |s| {
            s.clear_waf_events()
                .map_err(|e| format!("failed to clear WAF events: {e}"))
        })
        .await?;
    }

    let audit_ctx = crate::audit::AuditContext::new(&session, connect_info.as_ref(), &headers);
    crate::audit::record(
        &state,
        &audit_ctx,
        "waf.events_clear",
        ("waf_events", ""),
        None,
        None,
    )
    .await;

    Ok(json_data(serde_json::json!({"cleared": true})))
}

// ---- Custom WAF rules ----

/// JSON body for creating a user-defined WAF rule (regex pattern + category + severity).
#[derive(Debug, Deserialize)]
pub struct CreateCustomRuleRequest {
    /// Operator-assigned numeric rule id (must be unique).
    pub id: u32,
    /// Human-readable description.
    pub description: String,
    /// Rule category (e.g. `"sqli"`, `"xss"`).
    pub category: String,
    /// Rust `regex` pattern matched against the request.
    pub pattern: String,
    /// Severity level 1..=5 (higher = more urgent). Default 3.
    pub severity: Option<u8>,
}

/// The categories a custom rule can take: every rule category but the
/// one blocklist hits are recorded under.
pub fn custom_rule_categories() -> Vec<&'static str> {
    lorica_waf::RuleCategory::ALL
        .iter()
        .filter(|c| **c != lorica_waf::RuleCategory::IpBlocklist)
        .map(lorica_waf::RuleCategory::as_str)
        .collect()
}

/// POST /api/v1/waf/rules/custom - create a user-defined WAF rule
///
/// Validated in full (category, pattern, an id no custom rule holds)
/// before anything is written, then written to the store before the
/// engine, for the reason [`toggle_waf_rule`] gives.
pub async fn create_custom_rule(
    connect_info: crate::audit::ClientConnectInfo,
    headers: http::HeaderMap,
    Extension(state): Extension<AppState>,
    Extension(session): Extension<Session>,
    Json(body): Json<CreateCustomRuleRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let engine = state
        .waf_engine
        .as_ref()
        .ok_or_else(|| ApiError::BadRequest("WAF engine not initialized".into()))?;

    let category = body
        .category
        .parse::<lorica_waf::RuleCategory>()
        .map_err(|e| ApiError::BadRequest(format!("invalid category: {e}")))?;
    if category == lorica_waf::RuleCategory::IpBlocklist {
        return Err(ApiError::BadRequest(
            "invalid category: ip_blocklist is reserved for IP blocklist hits".into(),
        ));
    }
    lorica_waf::WafEngine::compile_custom_pattern(&body.pattern).map_err(ApiError::BadRequest)?;
    let severity = body.severity.unwrap_or(3);
    // Stored under the canonical name, whichever spelling was sent.
    let category_name = category.as_str();

    let audit_after = serde_json::json!({
        "id": body.id,
        "description": body.description.clone(),
        "category": category_name,
        "pattern": body.pattern.clone(),
        "severity": severity,
    });

    let rule_id = body.id;
    let stored_description = body.description.clone();
    let stored_pattern = body.pattern.clone();
    db_blocking(&state.store, move |store| {
        if store
            .load_waf_custom_rules()?
            .iter()
            .any(|(id, ..)| *id == rule_id)
        {
            return Err(ApiError::Conflict(format!(
                "custom rule {rule_id} already exists"
            )));
        }
        store.save_waf_custom_rule(
            rule_id,
            &stored_description,
            category_name,
            &stored_pattern,
            severity,
            true,
        )?;
        Ok(())
    })
    .await?;
    engine
        .add_custom_rule(
            rule_id,
            body.description.clone(),
            category,
            &body.pattern,
            severity,
        )
        .map_err(ApiError::BadRequest)?;

    state.notify_config_changed();

    let audit_ctx = crate::audit::AuditContext::new(&session, connect_info.as_ref(), &headers);
    crate::audit::record(
        &state,
        &audit_ctx,
        "waf.custom_rule_create",
        ("waf_rule", &rule_id.to_string()),
        None,
        Some(&audit_after),
    )
    .await;

    Ok(json_data(serde_json::json!({
        "id": rule_id,
        "description": body.description,
        "created": true,
    })))
}

/// GET /api/v1/waf/rules/custom - list user-defined WAF rules, and the
/// categories a new one may take.
pub async fn list_custom_rules(
    Extension(state): Extension<AppState>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let rules = if let Some(ref engine) = state.waf_engine {
        engine.list_custom_rules()
    } else {
        vec![]
    };
    let total = rules.len();
    Ok(json_data(serde_json::json!({
        "rules": rules,
        "total": total,
        "categories": custom_rule_categories(),
    })))
}

/// DELETE /api/v1/waf/rules/custom/:id - delete a user-defined WAF rule
pub async fn delete_custom_rule(
    connect_info: crate::audit::ClientConnectInfo,
    headers: http::HeaderMap,
    Extension(state): Extension<AppState>,
    Extension(session): Extension<Session>,
    axum::extract::Path(rule_id): axum::extract::Path<u32>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let engine = state
        .waf_engine
        .as_ref()
        .ok_or_else(|| ApiError::BadRequest("WAF engine not initialized".into()))?;

    db_blocking(&state.store, move |store| {
        if !store
            .load_waf_custom_rules()?
            .iter()
            .any(|(id, ..)| *id == rule_id)
        {
            return Err(ApiError::NotFound(format!("custom rule {rule_id}")));
        }
        store.delete_waf_custom_rule(rule_id)?;
        Ok(())
    })
    .await?;
    engine.remove_custom_rule(rule_id);
    state.notify_config_changed();

    let audit_ctx = crate::audit::AuditContext::new(&session, connect_info.as_ref(), &headers);
    crate::audit::record(
        &state,
        &audit_ctx,
        "waf.custom_rule_delete",
        ("waf_rule", &rule_id.to_string()),
        None,
        None,
    )
    .await;

    Ok(json_data(
        serde_json::json!({"deleted": true, "id": rule_id}),
    ))
}

// ---- IP Blocklist endpoints ----

/// GET /api/v1/waf/blocklist - get IP blocklist status
pub async fn get_blocklist_status(
    Extension(state): Extension<AppState>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let (enabled, count, source, is_custom, interval_s) = if let Some(ref engine) = state.waf_engine
    {
        let bl = engine.ip_blocklist();
        (
            bl.is_enabled(),
            bl.len(),
            bl.source_url(),
            bl.is_custom_source(),
            bl.refresh_interval_s(),
        )
    } else {
        (
            false,
            0,
            lorica_waf::ip_blocklist::DEFAULT_BLOCKLIST_URL.to_string(),
            false,
            lorica_waf::ip_blocklist::DEFAULT_REFRESH_INTERVAL_S,
        )
    };
    Ok(json_data(serde_json::json!({
        "enabled": enabled,
        "ip_count": count,
        "source": source,
        "is_custom": is_custom,
        "refresh_interval_s": interval_s,
    })))
}

/// JSON body for configuring the IP blocklist.
#[derive(Debug, Deserialize)]
pub struct BlocklistToggleRequest {
    /// Desired state for the IP blocklist (`true` = active).
    pub enabled: bool,
    /// Custom fetch source. Absent leaves the stored source alone;
    /// the empty string resets to the built-in Data-Shield feed;
    /// anything else must be an http(s) URL without userinfo.
    #[serde(default)]
    pub source_url: Option<String>,
    /// Refetch interval in seconds, bounded by
    /// `GlobalSettings::IP_BLOCKLIST_REFRESH_INTERVAL_MIN_S..=MAX_S`.
    /// Absent leaves the stored interval alone.
    #[serde(default)]
    pub refresh_interval_s: Option<i32>,
}

/// The longest custom blocklist source URL the API accepts, in bytes.
const BLOCKLIST_URL_MAX_LEN: usize = 2048;

/// Validate a custom blocklist source URL. The empty form is the
/// reset to the built-in feed and passes as itself. A custom URL must
/// parse, speak http or https, and carry no userinfo: credentials
/// belong in no URL this product stores, echoes on a status endpoint
/// and writes to an audit row. Internal addresses are allowed on
/// purpose - an operator mirroring the feed inside their network is
/// the use case - and the fetcher's no-redirect policy (audit L-7)
/// still holds, so a feed cannot bounce the fetch elsewhere.
pub(crate) fn validate_blocklist_source_url(raw: &str) -> Result<String, ApiError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if trimmed.len() > BLOCKLIST_URL_MAX_LEN {
        return Err(ApiError::BadRequest(format!(
            "blocklist source URL is longer than {BLOCKLIST_URL_MAX_LEN} bytes"
        )));
    }
    let url = reqwest::Url::parse(trimmed)
        .map_err(|e| ApiError::BadRequest(format!("invalid blocklist source URL: {e}")))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(ApiError::BadRequest(
            "blocklist source URL must be http or https".into(),
        ));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(ApiError::BadRequest(
            "blocklist source URL must not carry userinfo (user:password@)".into(),
        ));
    }
    Ok(trimmed.to_string())
}

/// Validate a blocklist refetch interval against the shipped bounds.
pub(crate) fn validate_blocklist_refresh_interval(interval_s: i32) -> Result<i32, ApiError> {
    let min = lorica_config::models::GlobalSettings::IP_BLOCKLIST_REFRESH_INTERVAL_MIN_S;
    let max = lorica_config::models::GlobalSettings::IP_BLOCKLIST_REFRESH_INTERVAL_MAX_S;
    if !(min..=max).contains(&interval_s) {
        return Err(ApiError::BadRequest(format!(
            "ip_blocklist_refresh_interval_s must be in {min}..={max}"
        )));
    }
    Ok(interval_s)
}

/// PUT /api/v1/waf/blocklist - configure the IP blocklist
///
/// Enables or disables the blocklist, and optionally moves its fetch
/// source (`source_url`, empty = the built-in feed) or its refetch
/// interval (`refresh_interval_s`). Turning it on, or changing the
/// source while it is on, fetches the list into this process at once,
/// so the answer counts what is now enforced. Each worker fetches its
/// own copy when the reload this signals reaches it
/// ([`apply_waf_state`]). A failed fetch keeps the previous list and
/// says why in `load_error`.
pub async fn toggle_blocklist(
    connect_info: crate::audit::ClientConnectInfo,
    headers: http::HeaderMap,
    Extension(state): Extension<AppState>,
    Extension(session): Extension<Session>,
    Json(body): Json<BlocklistToggleRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let engine = state
        .waf_engine
        .as_ref()
        .ok_or_else(|| ApiError::BadRequest("WAF engine not initialized".into()))?;

    let enabled = body.enabled;
    // Validate before anything is written: a refused body leaves the
    // stored source, interval and flag exactly as they were.
    let new_source = body
        .source_url
        .as_deref()
        .map(validate_blocklist_source_url)
        .transpose()?;
    let new_interval = body
        .refresh_interval_s
        .map(validate_blocklist_refresh_interval)
        .transpose()?;

    let stored_source = new_source.clone();
    db_blocking(&state.store, move |store| {
        let mut settings = store.get_global_settings()?;
        settings.ip_blocklist_enabled = enabled;
        if let Some(url) = &stored_source {
            settings.ip_blocklist_url = url.clone();
        }
        if let Some(interval_s) = new_interval {
            settings.ip_blocklist_refresh_interval_s = interval_s;
        }
        store.update_global_settings(&settings)
    })
    .await?;

    let blocklist = engine.ip_blocklist();
    let turned_on = enabled && !blocklist.is_enabled();
    let previous_source = blocklist.source_url();
    blocklist.set_enabled(enabled);
    if let Some(url) = &new_source {
        blocklist.set_source_url(url);
    }
    if let Some(interval_s) = new_interval {
        blocklist.set_refresh_interval_s(interval_s as u32);
    }
    let source_changed = blocklist.source_url() != previous_source;
    let load_error = if enabled && (turned_on || source_changed) {
        fetch_and_load_blocklist(blocklist).await.err()
    } else {
        None
    };
    let count = blocklist.len();

    // Notify workers so they apply the new blocklist state
    state.notify_config_changed();

    let mut payload = serde_json::json!({
        // The answer reports the enforced state: the source or flag
        // that applies after this write and any concurrent change.
        "enabled": blocklist.is_enabled(),
        "ip_count": count,
        "source": blocklist.source_url(),
        "is_custom": blocklist.is_custom_source(),
        "refresh_interval_s": blocklist.refresh_interval_s(),
    });
    if let Some(reason) = &load_error {
        payload["load_error"] = serde_json::Value::String(reason.clone());
    }
    let audit_ctx = crate::audit::AuditContext::new(&session, connect_info.as_ref(), &headers);
    crate::audit::record(
        &state,
        &audit_ctx,
        "waf.blocklist_toggle",
        ("waf_blocklist", ""),
        None,
        Some(&payload),
    )
    .await;

    Ok(json_data(payload))
}

/// What [`apply_waf_state`] changed that its caller has to act on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WafStateApplied {
    /// The IP blocklist went from off to on: the list itself is not in
    /// the store and has to be fetched.
    pub blocklist_turned_on: bool,
    /// The fetch source moved while the store holds the blocklist on:
    /// the enforced list came from the old source and has to be
    /// refetched. At startup this is also true for a stored custom
    /// source (the engine starts on the built-in one); the caller's
    /// condition `turned_on || (source_changed && enabled)` fetches
    /// once, not twice.
    pub blocklist_source_changed: bool,
}

/// Bring `engine` in line with the WAF state `store` holds: the IP
/// blocklist's enable flag, the disabled built-in rules and the custom
/// rules.
///
/// Every process that evaluates requests or answers the WAF API calls
/// it, at start and on every configuration change, so a change written
/// by another process (the API in supervisor mode, replication on a
/// follower) reaches this one's engine. A part the store cannot read
/// is left as it was, and logged.
pub fn apply_waf_state(
    store: &lorica_config::ConfigStore,
    engine: &lorica_waf::WafEngine,
) -> WafStateApplied {
    let mut blocklist_turned_on = false;
    let mut blocklist_source_changed = false;
    match store.get_global_settings() {
        Ok(settings) => {
            let blocklist = engine.ip_blocklist();
            blocklist_turned_on = settings.ip_blocklist_enabled && !blocklist.is_enabled();
            let previous_source = blocklist.source_url();
            blocklist.set_enabled(settings.ip_blocklist_enabled);
            // The stored source is validated on every sync as well as
            // on write, so a source from an import, a replicated blob
            // or an older build resolves to a usable http(s) URL. The
            // rejected value is neither fetched nor logged.
            let source = match validate_blocklist_source_url(&settings.ip_blocklist_url) {
                Ok(url) => url,
                Err(_) => {
                    tracing::warn!(
                        "WAF state: stored blocklist source is not a valid http(s) URL, using the built-in feed"
                    );
                    String::new()
                }
            };
            blocklist.set_source_url(&source);
            blocklist_source_changed = blocklist.source_url() != previous_source;
            // A stored interval is clamped to the supported range, so
            // every process refreshes on a cadence the loop can honour.
            let min = lorica_config::models::GlobalSettings::IP_BLOCKLIST_REFRESH_INTERVAL_MIN_S;
            let max = lorica_config::models::GlobalSettings::IP_BLOCKLIST_REFRESH_INTERVAL_MAX_S;
            let interval_s = settings.ip_blocklist_refresh_interval_s.clamp(min, max);
            if interval_s != settings.ip_blocklist_refresh_interval_s {
                tracing::warn!(
                    stored = settings.ip_blocklist_refresh_interval_s,
                    clamped = interval_s,
                    "WAF state: blocklist refresh interval outside bounds, clamped"
                );
            }
            blocklist.set_refresh_interval_s(interval_s as u32);
        }
        Err(e) => tracing::warn!(error = %e, "WAF state: settings unreadable, blocklist flag kept"),
    }
    match store.load_waf_disabled_rules() {
        Ok(ids) => engine.set_disabled_rules(&ids),
        Err(e) => tracing::warn!(error = %e, "WAF state: disabled rules unreadable, kept"),
    }
    match store.load_waf_custom_rules() {
        Ok(rows) => {
            let rules = rows
                .into_iter()
                .map(|(id, description, category, pattern, severity, enabled)| {
                    lorica_waf::CustomRule {
                        id,
                        description,
                        category: category
                            .parse()
                            .unwrap_or(lorica_waf::RuleCategory::ProtocolViolation),
                        pattern,
                        severity,
                        enabled,
                    }
                })
                .collect();
            for (id, reason) in engine.replace_custom_rules(rules) {
                tracing::warn!(rule_id = id, %reason, "WAF state: custom rule left out");
            }
        }
        Err(e) => tracing::warn!(error = %e, "WAF state: custom rules unreadable, kept"),
    }
    WafStateApplied {
        blocklist_turned_on,
        blocklist_source_changed,
    }
}

/// The largest blocklist body a fetch accepts, in bytes (32 MiB).
/// The built-in feed is ~80,000 lines, about 1.2 MB; a custom source
/// an order of magnitude larger still fits, and a misconfigured URL
/// answering with an endless body cannot exhaust the process.
pub const MAX_BLOCKLIST_BYTES: usize = 32 * 1024 * 1024;

/// Fetch and load the blocklist from its effective source URL.
/// Shared between the toggle and reload endpoints and the background
/// task. A fetch that fails, exceeds the size cap, parses to no valid
/// IP, or is superseded by a configuration change during the network
/// call leaves the previously loaded list and flag enforced.
pub async fn fetch_and_load_blocklist(
    blocklist: &lorica_waf::IpBlocklist,
) -> Result<usize, String> {
    let url = blocklist.source_url();
    let generation = blocklist.generation();

    // Disable redirect following on the blocklist fetcher : the
    // blocklist URL is operator-configurable (or comes from a third-
    // party feed) ; a redirect to an internal address would let an
    // attacker who controls the feed pivot into the supervisor's
    // loopback. Audit L-7.
    let tls = lorica_tls::http_client::public().map_err(|e| format!("trust roots: {e}"))?;
    let client = lorica_tls::http_client::client_builder(tls)
        .timeout(std::time::Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| format!("HTTP client error: {e}"))?;

    let mut response = client
        .get(&url)
        .send()
        .await
        .map_err(|e| format!("failed to fetch blocklist: {e}"))?;

    if !response.status().is_success() {
        return Err(format!("blocklist fetch returned {}", response.status()));
    }

    let cap_mib = MAX_BLOCKLIST_BYTES / (1024 * 1024);
    if let Some(declared) = response.content_length() {
        if declared > MAX_BLOCKLIST_BYTES as u64 {
            return Err(format!(
                "blocklist source declares {declared} bytes, over the {cap_mib} MiB cap"
            ));
        }
    }
    // Stream the body under the cap: a chunked response carries no
    // Content-Length to refuse up front.
    let mut body: Vec<u8> = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| format!("failed to read blocklist body: {e}"))?
    {
        if body.len() + chunk.len() > MAX_BLOCKLIST_BYTES {
            return Err(format!("blocklist source exceeded the {cap_mib} MiB cap"));
        }
        body.extend_from_slice(&chunk);
    }
    let text = String::from_utf8(body).map_err(|_| "blocklist body is not UTF-8".to_string())?;

    match blocklist.try_load_fetched_from_text(&text, generation) {
        Ok(count) => Ok(count),
        Err(lorica_waf::ip_blocklist::FetchedListRejected::Empty) => Err(
            "blocklist source returned no valid IP entries; keeping the previous list".to_string(),
        ),
        Err(lorica_waf::ip_blocklist::FetchedListRejected::ConfigurationChanged) => Err(
            "blocklist configuration changed during the fetch; keeping the previous list"
                .to_string(),
        ),
    }
}

/// The code of a blocklist reload whose fetch failed (502): the reason
/// names the source's answer, which an operator can act on.
pub const BLOCKLIST_FETCH_FAILED: &str = "blocklist_fetch_failed";

/// POST /api/v1/waf/blocklist/reload - reload the IP blocklist from the remote URL
///
/// Fetched into this process, then, in supervisor mode, into every
/// worker, each of which enforces its own copy.
pub async fn reload_blocklist(
    connect_info: crate::audit::ClientConnectInfo,
    headers: http::HeaderMap,
    Extension(state): Extension<AppState>,
    Extension(session): Extension<Session>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let engine = state
        .waf_engine
        .as_ref()
        .ok_or_else(|| ApiError::BadRequest("WAF engine not initialized".into()))?;

    let count = fetch_and_load_blocklist(engine.ip_blocklist())
        .await
        .map_err(|reason| {
            ApiError::coded(
                http::StatusCode::BAD_GATEWAY,
                BLOCKLIST_FETCH_FAILED,
                reason,
            )
        })?;
    // Supervisor mode: each worker holds its own copy of the list.
    if let Some(directives) = state.worker_directives() {
        let _ = directives.send(crate::workers::WorkerDirective::RefreshBlocklist);
    }

    let audit_ctx = crate::audit::AuditContext::new(&session, connect_info.as_ref(), &headers);
    crate::audit::record(
        &state,
        &audit_ctx,
        "waf.blocklist_reload",
        ("waf_blocklist", ""),
        None,
        None,
    )
    .await;

    Ok(json_data(serde_json::json!({
        "reloaded": true,
        "ip_count": count,
        "source": engine.ip_blocklist().source_url(),
        "is_custom": engine.ip_blocklist().is_custom_source(),
    })))
}

/// How often the refresh loop wakes to check whether a fetch is due.
/// Bounds how long a changed `ip_blocklist_refresh_interval_s` takes
/// to apply: at most one tick, not one old interval.
const BLOCKLIST_REFRESH_TICK: std::time::Duration = std::time::Duration::from_secs(30);

/// Spawn a background task that refreshes the IP blocklist periodically.
///
/// The interval and the source URL are read from the engine's
/// blocklist on every tick, where the WAF state sync
/// ([`apply_waf_state`]) puts the validated settings, so a dashboard
/// change reaches this loop without restarting it. The shipped
/// default is 6 hours (the built-in feed's update cadence). Only
/// fetches if the blocklist is enabled; a failed attempt is retried
/// after one interval, not every tick. Failures are logged, never
/// fatal. Ends when the process's shutdown begins
/// ([`crate::shutdown`]).
pub fn spawn_blocklist_refresh(
    engine: std::sync::Arc<lorica_waf::WafEngine>,
    tracker: &tokio_util::task::TaskTracker,
) -> tokio::task::JoinHandle<()> {
    tracker.spawn(async move {
        // Initial fetch at startup if blocklist is already enabled (restored from settings)
        if engine.ip_blocklist().is_enabled() {
            match fetch_and_load_blocklist(engine.ip_blocklist()).await {
                Ok(count) => {
                    tracing::info!(count, "IP blocklist loaded at startup");
                }
                Err(e) => {
                    tracing::warn!(error = %e, "IP blocklist initial load failed");
                }
            }
        }

        let mut last_attempt = std::time::Instant::now();
        while crate::shutdown::sleep(BLOCKLIST_REFRESH_TICK).await {
            let blocklist = engine.ip_blocklist();
            if !blocklist.is_enabled() {
                tracing::debug!("IP blocklist disabled, skipping refresh");
                // Hold the clock while disabled: the enable path
                // (toggle or state sync) fetches at once, and the loop
                // must not fetch a second time right behind it.
                last_attempt = std::time::Instant::now();
                continue;
            }
            let interval =
                std::time::Duration::from_secs(u64::from(blocklist.refresh_interval_s()));
            if last_attempt.elapsed() < interval {
                continue;
            }
            last_attempt = std::time::Instant::now();

            match fetch_and_load_blocklist(blocklist).await {
                Ok(count) => {
                    tracing::info!(count, "IP blocklist refreshed from remote");
                }
                Err(e) => {
                    tracing::warn!(
                        error = %e,
                        "IP blocklist refresh failed, keeping previous list"
                    );
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn event(category: lorica_waf::RuleCategory, ago: chrono::Duration) -> WafEvent {
        WafEvent {
            rule_id: 942_100,
            description: "test".into(),
            category,
            severity: 5,
            matched_field: "query".into(),
            matched_value: "x".into(),
            timestamp: (chrono::Utc::now() - ago).to_rfc3339(),
            client_ip: "192.0.2.10".into(),
            route_hostname: "example.com".into(),
            action: "blocked".into(),
        }
    }

    async fn stats_of(state: &AppState) -> serde_json::Value {
        let Json(body) = waf_stats(state, None).await.expect("stats");
        body["data"].clone()
    }

    /// Without a log store the counts come from the engine: the stored
    /// total is the ring's length, the windows are exact past it.
    #[tokio::test]
    async fn without_a_log_store_the_windows_are_not_bounded_by_the_ring() {
        let (mut state, _sessions, _limiter) = crate::tests::test_state().await;
        let engine = Arc::new(lorica_waf::WafEngine::new());
        state.waf_event_buffer = Some(engine.event_buffer());
        state.waf_engine = Some(Arc::clone(&engine));
        let recent = 600;
        engine.record_events(
            (0..recent)
                .map(|_| event(lorica_waf::RuleCategory::Xss, chrono::Duration::zero()))
                .collect(),
        );
        engine.record_events(vec![event(
            lorica_waf::RuleCategory::SqlInjection,
            chrono::Duration::hours(2),
        )]);
        let ring = engine.event_count() as u64;
        assert!(
            ring < recent,
            "the ring must overflow for this to mean anything"
        );

        let data = stats_of(&state).await;
        assert_eq!(data["stored_in"], "memory");
        assert_eq!(data["total_events"], ring);
        assert_eq!(data["total_1h"], recent);
        assert_eq!(data["total_24h"], recent + 1);
        assert_eq!(
            data["by_category_1h"],
            serde_json::json!([{ "category": "xss", "count": recent }])
        );
    }

    #[tokio::test]
    async fn with_a_log_store_the_last_hour_is_counted_from_the_table() {
        let (mut state, _sessions, _limiter) = crate::tests::test_state().await;
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Arc::new(crate::log_store::LogStore::open(dir.path()).expect("open"));
        for ago in [chrono::Duration::minutes(10), chrono::Duration::minutes(50)] {
            store
                .insert_waf_event(&event(lorica_waf::RuleCategory::Xss, ago))
                .expect("insert");
        }
        store
            .insert_waf_event(&event(
                lorica_waf::RuleCategory::PathTraversal,
                chrono::Duration::hours(3),
            ))
            .expect("insert");
        state.log_store = Some(store);

        let data = stats_of(&state).await;
        assert_eq!(data["stored_in"], "log_store");
        assert_eq!(data["total_events"], 3);
        assert_eq!(data["total_24h"], 3);
        assert_eq!(data["total_1h"], 2);
        assert_eq!(
            data["by_category_1h"],
            serde_json::json!([{ "category": "xss", "count": 2 }])
        );
        assert_eq!(data["by_category"].as_array().expect("array").len(), 2);
    }

    #[tokio::test]
    async fn the_stats_answer_carries_every_field_when_nothing_is_wired() {
        let (state, _sessions, _limiter) = crate::tests::test_state().await;
        let data = stats_of(&state).await;
        assert_eq!(
            data,
            serde_json::json!({
                "total_events": 0,
                "total_24h": 0,
                "total_1h": 0,
                "rule_count": 0,
                "by_category": [],
                "by_category_1h": [],
                "stored_in": "none",
            })
        );
    }

    /// The dashboard's endpoint reuses the persistent aggregates within
    /// [`DASHBOARD_WAF_STATS_MAX_AGE`], so a page polling it does not
    /// scan the table on every call, and a clear is seen at once.
    #[tokio::test]
    async fn the_dashboard_stats_are_cached_and_a_clear_is_seen_at_once() {
        let (mut state, _sessions, _limiter) = crate::tests::test_state().await;
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Arc::new(crate::log_store::LogStore::open(dir.path()).expect("open"));
        let insert = |store: &crate::log_store::LogStore| {
            store
                .insert_waf_event(&event(
                    lorica_waf::RuleCategory::Xss,
                    chrono::Duration::zero(),
                ))
                .expect("insert");
        };
        insert(&store);
        state.log_store = Some(Arc::clone(&store));
        let dashboard_total = |state: AppState| async move {
            let Json(body) = get_waf_stats(Extension(state)).await.expect("stats");
            body["data"]["total_events"].clone()
        };

        assert_eq!(dashboard_total(state.clone()).await, 1);
        insert(&store);
        assert_eq!(
            dashboard_total(state.clone()).await,
            1,
            "a second poll within the age reuses the first answer"
        );
        assert_eq!(
            stats_of(&state).await["total_events"],
            2,
            "the table holds both"
        );

        store.clear_waf_events().expect("clear");
        assert_eq!(dashboard_total(state).await, 0);
    }
}
