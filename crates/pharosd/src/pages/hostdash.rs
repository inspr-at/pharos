//! Only host observations travel here. Opening a local board is explicit, and
//! no URL, target or markup ever comes from the beacon.
use super::{e, host_href, short_span, FleetView, HostRow, PublicBasePath};
use pharos_core::{
    liveness, HostdashService, HostdashSnapshot, HostdashState, Liveness, HOSTDASH_TTL_SECS,
};
use std::fmt::Write as _;

fn snapshot(row: &HostRow) -> Option<&HostdashSnapshot> {
    row.report.as_ref()?.hostdash.as_ref()
}

fn seconds_left(row: &HostRow, now: i64) -> i64 {
    let (Some(host), Some(board)) = (&row.report, snapshot(row)) else {
        return 0;
    };
    if host.name != board.host
        || !board.is_fresh(now)
        || liveness(host.last_seen, host.heartbeat_interval_secs, now) != Liveness::Live
    {
        return 0;
    }
    let live_secs = host.heartbeat_interval_secs.unwrap_or(60).min(3600) as i64 * 2 + 1;
    let live_until = host.last_seen.unwrap_or_default().saturating_add(live_secs);
    board
        .generated
        .saturating_add(HOSTDASH_TTL_SECS)
        .min(live_until)
        .saturating_sub(now)
        .max(0)
}

pub(super) fn configured(row: &HostRow) -> bool {
    row.board_link.is_some()
        || row
            .report
            .as_ref()
            .is_some_and(|h| h.hostdash_unavailable || h.hostdash.is_some())
}

pub(super) fn needs_attention(row: &HostRow, now: i64) -> bool {
    snapshot(row).map_or_else(
        || configured(row),
        |board| {
            seconds_left(row, now) == 0
                || board.services.iter().any(|svc| {
                    matches!(
                        svc.state,
                        HostdashState::Fault | HostdashState::Stopped | HostdashState::Unknown
                    )
                })
        },
    )
}

fn status(svc: &HostdashService, fresh: bool) -> (&'static str, &'static str) {
    if !fresh {
        return ("unknown", "Unknown");
    }
    match svc.state {
        HostdashState::Running => ("running", "Running"),
        HostdashState::Ok => ("ok", "Last run OK"),
        HostdashState::Stopped => ("stopped", "Stopped"),
        HostdashState::Fault => ("fault", "Fault"),
        HostdashState::Muted => ("muted", "Muted"),
        HostdashState::Unknown => ("unknown", "Unknown"),
    }
}

fn summary(board: &HostdashSnapshot, fresh: bool) -> String {
    if !fresh {
        return "Service report expired".into();
    }
    let mut counts = [0; 5];
    for service in &board.services {
        counts[match service.state {
            HostdashState::Running => 0,
            HostdashState::Ok => 1,
            HostdashState::Fault | HostdashState::Stopped => 2,
            HostdashState::Muted => 3,
            HostdashState::Unknown => 4,
        }] += 1;
    }
    counts
        .into_iter()
        .zip([
            ("running", ""),
            ("last run OK", ""),
            ("failed", "danger"),
            ("muted", "warn"),
            ("unknown", ""),
        ])
        .filter(|(count, _)| *count != 0)
        .map(|(count, (label, tone))| match tone {
            "" => format!("<span>{count} {label}</span>"),
            _ => format!(r#"<span class="{tone}">{count} {label}</span>"#),
        })
        .collect::<Vec<_>>()
        .join(" · ")
}

pub(super) fn strip(base: &PublicBasePath, view: &FleetView, row: &HostRow) -> String {
    let Some(board) = snapshot(row) else {
        return if configured(row) {
            r#"<span class="sub">No service report</span>"#.into()
        } else {
            String::new()
        };
    };
    let ttl = seconds_left(row, view.now);
    let age = short_span(view.now.saturating_sub(board.generated).max(0) as u64);
    let mut lights = String::new();
    for group in board.services.chunk_by(|a, b| a.group == b.group) {
        lights.push_str(r#"<span class="light-group">"#);
        for svc in group {
            let (state, label) = status(svc, ttl > 0);
            let _ = write!(
                lights,
                r#"<span data-service-light class="service-light" data-state="{state}" title="{} · {} · {label} · {age} ago"></span>"#,
                e(&svc.group),
                e(&svc.name)
            );
        }
        lights.push_str("</span>");
    }
    format!(
        r#"<a class="service-strip" data-service-strip data-service-ttl="{ttl}" href="{}#services"><span class="lights" aria-hidden="true">{lights}</span><span class="sr">{} services, </span><span data-service-summary>{}</span></a>"#,
        host_href(base, &row.name),
        e(&row.name),
        summary(board, ttl > 0)
    )
}

pub(super) fn navigation(base: &PublicBasePath, view: &FleetView, row: &HostRow) -> String {
    let mut names: Vec<_> = view.rows.iter().map(|r| r.name.as_str()).collect();
    if names.len() < 2 {
        return String::new();
    }
    names.sort_unstable();
    let Ok(i) = names.binary_search(&row.name.as_str()) else {
        return String::new();
    };
    let prev = names[(i + names.len() - 1) % names.len()];
    let next = names[(i + 1) % names.len()];
    let mut options = String::new();
    for name in names {
        let selected = if name == row.name { " selected" } else { "" };
        let _ = write!(
            options,
            r#"<option value="{}"{selected}>{}</option>"#,
            host_href(base, name),
            e(name)
        );
    }
    format!(
        r#"<nav class="host-switch" aria-label="Host navigation"><a href="{}" rel="prev" aria-label="Previous host" title="Previous host · {}">←</a><select data-choose-host aria-label="Choose host" hidden>{options}</select><a href="{}" rel="next" aria-label="Next host" title="Next host · {}">→</a></nav>"#,
        host_href(base, prev),
        e(prev),
        host_href(base, next),
        e(next)
    )
}

pub(super) fn detail(view: &FleetView, row: &HostRow) -> String {
    let security = row.security(view);
    let count = security.affected();
    let pending = if view.data.is_none() {
        "Watchlist unavailable".to_string()
    } else if security.unknown > 0 {
        format!("{count} open · {} unverified", security.unknown)
    } else {
        format!("{count} open")
    };
    let local = row.board_link.as_deref().map(|url| format!(
        r#"<a class="textlink" rel="noreferrer noopener" href="{}">Open locally<span aria-hidden="true"> ↗</span></a>"#, e(url)
    )).unwrap_or_default();
    let mut html = format!(
        r##"<section id="services" data-board class="card service-board" aria-label="HostDash services"><div class="card-head"><h2>Services</h2><a class="board-cves" href="#watched">Watched CVEs · {pending}</a>{local}</div>"##
    );
    let Some(board) = snapshot(row) else {
        html.push_str(r#"<p class="none">No service report</p></section>"#);
        return html;
    };
    let ttl = seconds_left(row, view.now);
    let age = short_span(view.now.saturating_sub(board.generated).max(0) as u64);
    let _ = write!(
        html,
        r#"<div data-service-ttl="{ttl}"><div class="service-bar"><div><strong data-service-summary>{}</strong><p>Reported by the host · {age} ago</p></div><label class="board-search">{}<input hidden type="search" aria-label="Search services" placeholder="Search services" data-service-search></label></div><div class="service-groups">"#,
        summary(board, ttl > 0),
        crate::icons::icon("search", ""),
    );
    // Preserve the host's group and service order.
    for group in board.services.chunk_by(|a, b| a.group == b.group) {
        let _ = write!(
            html,
            r#"<div class="service-group"><div class="service-heading"><h3>{}</h3><span data-service-count aria-hidden="true">{}</span></div><ul>"#,
            e(&group[0].group),
            group.len()
        );
        for svc in group {
            let (state, label) = status(svc, ttl > 0);
            let _ = write!(
                html,
                r#"<li class="service-row" id="{}"><span data-service-light class="service-light" data-state="{state}" aria-hidden="true"></span><span>{}</span><span class="service-state">{label}</span></li>"#,
                e(&svc.id),
                e(&svc.name)
            );
        }
        html.push_str("</ul></div>");
    }
    html.push_str(r#"</div><p data-no-services hidden>No matching services.</p></div></section>"#);
    html
}
