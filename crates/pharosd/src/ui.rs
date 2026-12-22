//! Release identity, browser assets and the Fleet page.

use axum::extract::Query;

use super::*;
use crate::fleet_view::FleetView;
use crate::pages::{
    render_cve, render_fleet, render_handled, render_host, render_not_found, render_updates,
    Arrange, FleetQuery,
};

pub(super) const FAVICON_SVG: &str = include_str!("../assets/ui/favicon.svg");
pub(super) const APP_VERSION: &str = env!("PHAROS_APP_VERSION");
pub(super) const VERSION_SCHEME: &str = env!("PHAROS_VERSION_SCHEME");
pub(super) const RELEASE_CHANNEL: &str = env!("PHAROS_RELEASE_CHANNEL");
pub(super) const RELEASE_SEQUENCE: &str = env!("PHAROS_RELEASE_SEQUENCE");
pub(super) const LAST_LEGACY_VERSION: &str = env!("PHAROS_LAST_LEGACY_VERSION");
pub(super) const LAST_LEGACY_RELEASE_SEQUENCE: &str = env!("PHAROS_LAST_LEGACY_RELEASE_SEQUENCE");
pub(super) const FIRST_CALENDAR_VERSION: &str = env!("PHAROS_FIRST_CALENDAR_VERSION");
pub(super) const FIRST_CALENDAR_RELEASE_SEQUENCE: &str =
    env!("PHAROS_FIRST_CALENDAR_RELEASE_SEQUENCE");
pub(super) const LAST_CALENDAR_V1_VERSION: &str = env!("PHAROS_LAST_CALENDAR_V1_VERSION");
pub(super) const LAST_CALENDAR_V1_RELEASE_SEQUENCE: &str =
    env!("PHAROS_LAST_CALENDAR_V1_RELEASE_SEQUENCE");
pub(super) const FIRST_CALENDAR_V2_VERSION: &str = env!("PHAROS_FIRST_CALENDAR_V2_VERSION");
pub(super) const FIRST_CALENDAR_V2_RELEASE_SEQUENCE: &str =
    env!("PHAROS_FIRST_CALENDAR_V2_RELEASE_SEQUENCE");
pub(super) const GIT_COMMIT: &str = env!("PHAROS_GIT_COMMIT");
const CHANGELOG_MD: &str = include_str!("../../../docs/CHANGELOG.md");
const LOGOUT_CSRF_RUNTIME: &str = include_str!("../assets/ui/logout-csrf.html");
const APP_CSS: &str = include_str!("../assets/ui/app.css");
const APP_JS: &str = include_str!("../assets/ui/app.js");
const FLEET_HORIZON_WEBP: &[u8] = include_bytes!("../assets/ui/fleet-horizon.webp");
const SIDEBAR_LIGHTHOUSE_WEBP: &[u8] = include_bytes!("../assets/ui/sidebar-lighthouse.webp");
pub(super) const CALENDAR_VERSION_BOOTSTRAP_JS: &str =
    include_str!("../assets/calendar-version-bootstrap.mjs");
pub(super) const CALENDAR_VERSION_JS: &str =
    include_str!("../assets/vendor/calendar-version-display/version.js");
pub(super) const CALENDAR_VERSION_PRESENTATION_JS: &str =
    include_str!("../assets/vendor/calendar-version-display/presentation.js");
pub(super) const CALENDAR_VERSION_INTERACTION_JS: &str =
    include_str!("../assets/vendor/calendar-version-display/version-interaction.js");

/// Display settings from the complete, pinned INSPR renderer bundle. The check
/// script and build script verify every file in it.
pub(super) const CALENDAR_VERSION_DISPLAY_JSON: &str =
    include_str!("../assets/vendor/calendar-version-display/display.json");

const CALENDAR_VERSION_BRAND: &str = "#1f7fb5";

pub(super) fn release_label() -> String {
    format!("v{APP_VERSION}")
}

pub(super) fn release_label_html() -> String {
    format!(
        r#"<span data-calendar-display data-canonical="{version}" data-version="v{version}" data-scheme="{scheme}" data-brand="{brand}">v{version}</span>"#,
        version = html_escape(APP_VERSION),
        scheme = html_escape(VERSION_SCHEME),
        brand = CALENDAR_VERSION_BRAND,
    )
}

// Only the changelog's headings, dated releases, lists and paragraphs are markup.
fn changelog_html(markdown: &str) -> String {
    let date_format = time::format_description::parse_borrowed::<2>("[year]-[month]-[day]")
        .expect("release date format");
    let mut html = String::new();
    let mut in_list = false;
    let mut unreleased = false;
    for line in markdown.lines().map(str::trim) {
        if in_list && !line.starts_with("- ") {
            html.push_str("</ul>");
            in_list = false;
        }
        if let Some(heading) = line.strip_prefix("## ") {
            unreleased = heading.eq_ignore_ascii_case("Unreleased");
            if unreleased {
                continue;
            }
            if let Some((version, date)) = heading
                .rsplit_once(" - ")
                .filter(|(_, date)| time::Date::parse(date, &date_format).is_ok())
            {
                html.push_str(&format!(
                    r#"<h3 class="release-entry-heading" title="{date}"><span class="release-entry-version">{version}</span> <time class="release-age" datetime="{date}" title="{date}">{date}</time></h3>"#,
                    version = html_escape(version),
                    date = html_escape(date),
                ));
            } else {
                html.push_str(&format!("<h3>{}</h3>", html_escape(heading)));
            }
        } else if unreleased || line.is_empty() {
            continue;
        } else if let Some(title) = line.strip_prefix("# ") {
            html.push_str(&format!("<h2>{}</h2>", html_escape(title)));
        } else if let Some(item) = line.strip_prefix("- ") {
            if !in_list {
                html.push_str("<ul>");
                in_list = true;
            }
            html.push_str(&format!("<li>{}</li>", html_escape(item)));
        } else {
            html.push_str(&format!("<p>{}</p>", html_escape(line)));
        }
    }
    if in_list {
        html.push_str("</ul>");
    }
    html
}

pub(super) fn release_dialog() -> &'static str {
    // The entire dialog is fixed for the lifetime of this build.
    static DIALOG: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
        format!(
            r#"<dialog id="release-history" aria-modal="true" aria-labelledby="release-history-title">
<header><h2 id="release-history-title">Release history</h2><button class="btn" type="button" data-release-close autofocus>Close</button></header>
<div class="release-info">
<p>Running <span class="mono">{version}</span> · build <span class="mono">{commit}</span></p>
<dl><div><dt>Scheme</dt><dd title="{scheme}">{label}</dd></div><div><dt>Channel</dt><dd>{channel}</dd></div><div><dt>Sequence</dt><dd>#{sequence}</dd></div></dl>
<a href="https://github.com/inspr-at/pharos/releases/download/{version}/release-set.json" download="release-set.json" target="_blank" rel="noopener noreferrer">Download release-set.json</a>
</div>
<div class="release-body">{history}</div>
</dialog>"#,
            version = html_escape(&release_label()),
            commit = html_escape(GIT_COMMIT),
            scheme = html_escape(VERSION_SCHEME),
            label = html_escape(env!("PHAROS_VERSION_SCHEME_LABEL")),
            channel = html_escape(RELEASE_CHANNEL),
            sequence = html_escape(RELEASE_SEQUENCE),
            history = changelog_html(CHANGELOG_MD),
        )
    });
    &DIALOG
}

fn app_href(base: &PublicBasePath, endpoint: &str) -> String {
    html_escape(&base.href(endpoint))
}

pub(super) fn document_head(base: &PublicBasePath, title: &str) -> String {
    format!(
        r#"<!doctype html><html lang="en" class="fl" data-theme="light"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>{title} · Pharos</title><link rel="icon" href="{favicon}"><link rel="stylesheet" href="{stylesheet}"><meta name="inspr-calendar-version-display" content="{display}"><script src="{script}"></script><script type="module" src="{bootstrap}"></script></head>"#,
        title = html_escape(title),
        favicon = app_href(base, "/favicon.svg"),
        stylesheet = app_href(base, "/assets/ui/app.css"),
        script = app_href(base, "/assets/ui/app.js"),
        display = html_escape(CALENDAR_VERSION_DISPLAY_JSON),
        bootstrap = app_href(base, "/assets/calendar-version-bootstrap.mjs"),
    )
}

/// Double-submit logout: the runtime copies the CSRF cookie into the form.
/// The mark tells the live refresh, and the server on sign-out, which session
/// this page was drawn for.
pub(super) fn account_html(base: &PublicBasePath, user: Option<&AuthUser>) -> String {
    let Some(user) = user else {
        return String::new();
    };
    format!(
        r#"<div class="side-foot"><span class="side-user"><span class="side-avatar" aria-hidden="true"></span><span class="side-name">{name}</span></span><form class="side-logout-form" action="{logout}" method="post" data-logout-form data-session-mark="{mark}"><input type="hidden" name="session_mark" value="{mark}"><input type="hidden" name="csrf" value="" data-logout-csrf><button class="side-logout" type="submit" aria-label="Sign out" title="Sign out">{sign_out}</button></form></div>{LOGOUT_CSRF_RUNTIME}"#,
        name = html_escape(&user.display_name),
        mark = html_escape(&user.page_mark),
        logout = app_href(base, "/auth/logout"),
        sign_out = crate::icons::icon("sign-out", ""),
    )
}

#[derive(Default, serde::Deserialize)]
pub(super) struct FleetParams {
    cve: Option<String>,
    arrange: Option<String>,
    q: Option<String>,
}

/// Everything a page shows at this moment.
pub(super) fn fleet_view(state: &AppState) -> FleetView {
    let now = now_unix();
    let probes = state
        .host_probes
        .as_deref()
        .map(|runtime| runtime.snapshot(now))
        .unwrap_or_default();
    let mut view = FleetView::build(
        state.fleet_data.as_deref().map(FleetDataRuntime::view),
        state.store.list(),
        probes,
        now,
    );
    for row in &mut view.rows {
        row.board_link = state.board_links.get(&row.name).cloned();
    }
    view
}

// Only the operator can supply destinations. Never accept one from a beacon.
pub(super) fn board_links(
    raw: Option<&str>,
) -> Result<std::collections::BTreeMap<String, String>, &'static str> {
    let Some(raw) = raw else {
        return Ok(Default::default());
    };
    let mut links: std::collections::BTreeMap<String, String> =
        serde_json::from_str(raw).map_err(|_| "expected a JSON object")?;
    for target in links.values_mut() {
        let url = url::Url::parse(target).map_err(|_| "invalid local board URL")?;
        if !matches!(url.scheme(), "http" | "https")
            || !url.has_host()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.fragment().is_some()
            || url.query().is_some()
            || url.path() != "/"
            || !matches!(
                target.strip_prefix(url.origin().ascii_serialization().as_str()),
                Some("" | "/")
            )
        {
            return Err("expected a canonical HTTP(S) origin");
        }
        *target = url.into();
    }
    Ok(links)
}

#[test]
fn operator_links_are_plain_web_origins() {
    assert!(board_links(None).unwrap().is_empty());
    assert_eq!(
        board_links(Some(r#"{"node-a":"https://board.example.test"}"#)).unwrap()["node-a"],
        "https://board.example.test/"
    );
    for invalid in [
        "javascript:void(0)",
        "//node-a",
        "https://user@node-a/",
        "https://node-a/?id=123",
        "http://node-a/redirect",
        "http://node-a/#fragment",
    ] {
        assert!(board_links(Some(&serde_json::json!({"node-a":invalid}).to_string())).is_err());
    }
}

fn personal_view(state: &AppState, user: Option<&AuthUser>) -> FleetView {
    let mut view = fleet_view(state);
    view.hidden = user.and_then(|user| state.visibility.hidden(&user.operator_ref));
    view
}

#[derive(serde::Deserialize)]
pub(super) struct VisibilityForm {
    hide: Option<String>,
    unhide: Option<String>,
    arrange: Option<String>,
    q: Option<String>,
    cve: Option<String>,
    session_mark: Option<String>,
}

/// Browser-only, explicit and safe to repeat. Fetch Metadata is set by the
/// browser even for ordinary HTML forms. Reject missing or cross-site context.
/// A page outlives its sign-in, so also reject one drawn for another session.
pub(super) async fn update_visibility(
    State(state): State<AppState>,
    headers: HeaderMap,
    axum::Form(form): axum::Form<VisibilityForm>,
) -> Response {
    let Some(user) = state.auth.human_user(&headers) else {
        return StatusCode::FORBIDDEN.into_response();
    };
    if headers
        .get("sec-fetch-site")
        .is_none_or(|site| site != "same-origin")
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    let query = FleetQuery {
        arrange: Arrange::parse(form.arrange.as_deref()),
        q: form.q.unwrap_or_default(),
        cve: form.cve.filter(|id| !id.is_empty()),
    };
    let location = format!(
        "{}#hosts",
        crate::pages::fleet_location(&state.public_base_path, &query, query.cve.as_deref())
    );
    if !user.drew(form.session_mark.as_deref()) {
        return auth::sign_in_changed(
            &state.public_base_path,
            "Nothing was changed. Reload Fleet to go on.",
            &location,
        );
    }
    let (host, hide) = match (form.hide, form.unhide) {
        (Some(name), None) => (name, true),
        (None, Some(name)) => (name, false),
        _ => return StatusCode::BAD_REQUEST.into_response(),
    };
    if hide && fleet_view(&state).row(&host).is_none() {
        return StatusCode::NOT_FOUND.into_response();
    }
    let visibility = state.visibility.clone();
    if !matches!(
        tokio::task::spawn_blocking(move || visibility.set_hidden(&user.operator_ref, &host, hide))
            .await,
        Ok(Ok(()))
    ) {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "Could not confirm your preference. Reload Fleet and try again.",
        )
            .into_response();
    }
    (no_store_headers(), Redirect::to(&location)).into_response()
}

pub(super) async fn home(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(params): Query<FleetParams>,
) -> impl IntoResponse {
    let query = FleetQuery {
        cve: params.cve,
        arrange: Arrange::parse(params.arrange.as_deref()),
        q: params.q.unwrap_or_default(),
    };
    let user = state.auth.human_user(&headers);
    no_store_html(
        &state,
        render_fleet(
            &state.public_base_path,
            user.as_ref(),
            &personal_view(&state, user.as_ref()),
            &query,
        ),
    )
}

pub(super) async fn updates_page(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> impl IntoResponse {
    no_store_html(
        &state,
        render_updates(
            &state.public_base_path,
            state.auth.human_user(&headers).as_ref(),
            &fleet_view(&state),
        ),
    )
}

pub(super) async fn handled_page(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> impl IntoResponse {
    no_store_html(
        &state,
        render_handled(
            &state.public_base_path,
            state.auth.human_user(&headers).as_ref(),
            &fleet_view(&state),
        ),
    )
}

fn found_or_404(
    state: &AppState,
    headers: &HeaderMap,
    page: Option<String>,
    what: &str,
) -> Response {
    match page {
        Some(page) => no_store_html(state, page).into_response(),
        None => (
            StatusCode::NOT_FOUND,
            no_store_html(
                state,
                render_not_found(
                    &state.public_base_path,
                    state.auth.human_user(headers).as_ref(),
                    what,
                    now_unix(),
                ),
            ),
        )
            .into_response(),
    }
}

pub(super) async fn cve_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let page = render_cve(
        &state.public_base_path,
        state.auth.human_user(&headers).as_ref(),
        &fleet_view(&state),
        &id,
    );
    found_or_404(&state, &headers, page, &id)
}

pub(super) async fn host_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(name): AxumPath<String>,
) -> Response {
    let user = state.auth.human_user(&headers);
    let page = render_host(
        &state.public_base_path,
        user.as_ref(),
        &personal_view(&state, user.as_ref()),
        &name,
    );
    found_or_404(&state, &headers, page, &name)
}

/// The page's stylesheet, script and art. Nothing here says anything about a host.
pub(super) async fn ui_asset(AxumPath(name): AxumPath<String>) -> Response {
    let (content_type, body): (&str, &[u8]) = match name.as_str() {
        "app.css" => ("text/css; charset=utf-8", APP_CSS.as_bytes()),
        "app.js" => ("application/javascript; charset=utf-8", APP_JS.as_bytes()),
        "fleet-horizon.webp" => ("image/webp", FLEET_HORIZON_WEBP),
        "sidebar-lighthouse.webp" => ("image/webp", SIDEBAR_LIGHTHOUSE_WEBP),
        _ => return StatusCode::NOT_FOUND.into_response(),
    };
    (
        [
            (header::CONTENT_TYPE, content_type),
            (header::CACHE_CONTROL, "no-cache, must-revalidate"),
        ],
        body,
    )
        .into_response()
}

pub(super) async fn calendar_version_bootstrap_asset() -> impl IntoResponse {
    (
        [
            (
                header::CONTENT_TYPE,
                "application/javascript; charset=utf-8",
            ),
            (header::CACHE_CONTROL, "no-cache, must-revalidate"),
        ],
        CALENDAR_VERSION_BOOTSTRAP_JS,
    )
}

pub(super) async fn calendar_version_bundle_asset(AxumPath(name): AxumPath<String>) -> Response {
    let source = match name.as_str() {
        "version.js" => CALENDAR_VERSION_JS,
        "presentation.js" => CALENDAR_VERSION_PRESENTATION_JS,
        "version-interaction.js" => CALENDAR_VERSION_INTERACTION_JS,
        _ => return StatusCode::NOT_FOUND.into_response(),
    };
    (
        [
            (
                header::CONTENT_TYPE,
                "application/javascript; charset=utf-8",
            ),
            (header::CACHE_CONTROL, "no-cache, must-revalidate"),
        ],
        source,
    )
        .into_response()
}

pub(super) async fn favicon_svg() -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "image/svg+xml; charset=utf-8"),
            (header::CACHE_CONTROL, "public, max-age=86400"),
        ],
        FAVICON_SVG,
    )
}

pub(super) fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text_content(html: &str) -> String {
        let mut text = String::new();
        let mut in_tag = false;
        for ch in html.chars() {
            match ch {
                '<' => in_tag = true,
                '>' => in_tag = false,
                _ if !in_tag => text.push(ch),
                _ => {}
            }
        }
        text
    }

    #[test]
    fn calendar_version_display_embeds_the_pinned_pretty_contract() {
        let data: serde_json::Value =
            serde_json::from_str(CALENDAR_VERSION_DISPLAY_JSON).expect("display configuration");
        assert_eq!(data["schema"], "inspr.calver-display.v3");
        assert_eq!(data["scheme"], "inspr-calver-3");
        assert_eq!(data["design_revision"], 4);
        assert_eq!(
            data["segments"],
            serde_json::json!(["yy", "mm", "dd", "hh", "mi", "ss"])
        );
        assert!(data["pretty"]["separators"].is_object());
    }

    #[test]
    fn changelog_renderer_escapes_operator_text() {
        let html = changelog_html(
            "# <Pharos>\n## UNRELEASED\n- hidden\n## A&B - 2026-07-09\n- <script>\n- \"quoted\"\nO'Brien\n## <draft> - 2026-02-30",
        );
        assert!(html.starts_with("<h2>&lt;Pharos&gt;</h2>"));
        assert!(!html.contains("UNRELEASED"));
        assert!(!html.contains("hidden"));
        assert!(html.contains(r#"class="release-entry-version">A&amp;B</span>"#));
        assert!(html.contains(r#"datetime="2026-07-09" title="2026-07-09""#));
        assert!(html.contains("<ul><li>&lt;script&gt;</li><li>&quot;quoted&quot;</li></ul>"));
        assert!(html.ends_with("<p>O&#39;Brien</p><h3>&lt;draft&gt; - 2026-02-30</h3>"));
    }

    #[test]
    fn release_label_keeps_canonical_fallback_and_declared_scheme() {
        let html = release_label_html();
        assert!(html.contains(r#"data-calendar-display"#));
        assert!(html.contains(&format!(r#"data-canonical="{APP_VERSION}""#)));
        assert!(html.contains(&format!(r#"data-version="v{APP_VERSION}""#)));
        assert!(html.contains(&format!(r#"data-scheme="{VERSION_SCHEME}""#)));
        assert!(html.contains(r##"data-brand="#1f7fb5""##));
        assert_eq!(text_content(&html), release_label());
    }

    #[test]
    fn document_head_carries_one_embedded_config_and_base_aware_assets() {
        let head = document_head(&PublicBasePath::parse("/pharos").unwrap(), "Fleet");
        assert_eq!(head.matches("inspr-calendar-version-display").count(), 1);
        assert!(head.contains("inspr.calver-display.v3"));
        assert!(head.contains(r#"src="/pharos/assets/calendar-version-bootstrap.mjs""#));
        assert!(head.contains(r#"href="/pharos/favicon.svg""#));
        assert!(head.contains(r#"href="/pharos/assets/ui/app.css""#));
        assert!(head.contains(r#"src="/pharos/assets/ui/app.js""#));
        assert!(head.contains("<title>Fleet · Pharos</title>"));
    }

    #[test]
    fn signed_in_pages_offer_a_mount_aware_logout() {
        let user = AuthUser {
            operator_ref: String::new(),
            display_name: "<operator>".to_string(),
            page_mark: "page-mark".to_string(),
        };
        let html = account_html(&PublicBasePath::parse("/pharos").unwrap(), Some(&user));
        assert!(html.contains("&lt;operator&gt;"));
        assert!(html.contains(r#"action="/pharos/auth/logout""#));
        assert!(html.contains("data-logout-csrf"));
        assert!(html.contains(r#"data-session-mark="page-mark""#));
        assert!(html.contains(r#"name="session_mark" value="page-mark""#));
        assert!(account_html(&PublicBasePath::root(), None).is_empty());
    }

    #[tokio::test]
    async fn calendar_renderer_assets_are_local_revalidated_modules() {
        let bootstrap = calendar_version_bootstrap_asset().await.into_response();
        assert_eq!(bootstrap.status(), StatusCode::OK);
        assert_eq!(
            bootstrap.headers().get(header::CACHE_CONTROL).unwrap(),
            "no-cache, must-revalidate"
        );
        let bootstrap = axum::body::to_bytes(bootstrap.into_body(), usize::MAX)
            .await
            .expect("bootstrap body");
        assert!(bootstrap.starts_with(b"import { renderVersion }"));

        let renderer = calendar_version_bundle_asset(AxumPath("version.js".to_string())).await;
        assert_eq!(renderer.status(), StatusCode::OK);
        let missing = calendar_version_bundle_asset(AxumPath("other.js".to_string())).await;
        assert_eq!(missing.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn favicon_is_an_svg() {
        assert!(FAVICON_SVG.starts_with("<svg"));
        let response = favicon_svg().await.into_response();
        assert_eq!(
            response.headers().get(header::CONTENT_TYPE).unwrap(),
            "image/svg+xml; charset=utf-8"
        );
    }
}
