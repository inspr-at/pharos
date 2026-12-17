//! Only host observations travel here. Opening a local board is explicit, and
//! no URL, target or markup ever comes from the beacon.
use super::{e, host_href, short_span, FleetView, HostRow, PublicBasePath};
use crate::icons::icon;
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

/// A section mark for a group, from the sprite. A host sends a free name and
/// nothing else, so the mark is chosen here by familiar words, English or
/// German, and never by state; an unfamiliar or empty name gets the neutral mark.
fn group_mark(group: &str) -> &'static str {
    const MARKS: &[(&str, &str)] = &[
        ("group-network", "network networking routing router dns proxy vpn gateway ingress netzwerk"),
        ("group-monitoring", "monitoring monitor metrics observability telemetry logs logging alerts alerting health überwachung"),
        ("group-storage", "storage backup backups archive files disks data database databases sync speicher daten"),
        ("group-maintenance", "maintenance updates jobs timers scheduler schedule housekeeping system wartung"),
        ("group-apps", "applications application apps web sites anwendungen"),
        ("package", "delivery deploy deployment deployments build builds release releases pipeline pipelines"),
        ("group-security", "security auth identity secrets access firewall sicherheit"),
        ("group-media", "media audio video music streaming photos medien"),
        ("group-home", "home automation smarthome haus hausautomation zuhause"),
        ("grid", "fleet fleets agent agents ops operations betrieb"),
        ("data-file", "docs documents documentation dokumente dokumentation"),
        ("server", "platform platforms servers plattform plattformen"),
        ("beacon", "signal signals messaging nachrichten"),
        ("eye", "camera cameras kamera kameras"),
    ];
    group
        .split(|c: char| !c.is_alphanumeric())
        .map(str::to_lowercase)
        .find_map(|word| {
            MARKS
                .iter()
                .find(|(_, known)| known.split(' ').any(|known| known == word))
                .map(|(mark, _)| *mark)
        })
        .unwrap_or("group-other")
}

/// The same shape a light wears, beside the words that count it.
fn mark(state: &str) -> String {
    format!(r#"<span class="service-light" data-mark="{state}" aria-hidden="true"></span>"#)
}

fn expired() -> String {
    format!(
        r#"<span class="service-expired">{}Service report expired</span>"#,
        icon("stale", "")
    )
}

/// How many services need a look, by the kind of light that shows them.
fn exceptions(
    services: &[HostdashService],
) -> [(usize, &'static str, &'static str, &'static str); 3] {
    let count = |states: &[HostdashState]| {
        services
            .iter()
            .filter(|svc| states.contains(&svc.state))
            .count()
    };
    [
        (
            count(&[HostdashState::Fault, HostdashState::Stopped]),
            "failed",
            "fault",
            "danger",
        ),
        (count(&[HostdashState::Muted]), "muted", "muted", "warn"),
        (count(&[HostdashState::Unknown]), "unknown", "unknown", ""),
    ]
}

/// What the lights add up to. Exceptions lead, each with its light's shape, and
/// a lone one is named; the quiet totals follow. A separator stays with the
/// words before it, so no line can start with one.
fn summary(board: &HostdashSnapshot, fresh: bool) -> String {
    if !fresh {
        return expired();
    }
    let healthy = |state| {
        board
            .services
            .iter()
            .filter(|svc| svc.state == state)
            .count()
    };
    let odd: Vec<&HostdashService> = board
        .services
        .iter()
        .filter(|svc| !matches!(svc.state, HostdashState::Running | HostdashState::Ok))
        .collect();
    let mut html = String::new();
    if !odd.is_empty() {
        let named = match odd.as_slice() {
            [only] => format!(r#": <span class="service-named">{}</span>"#, e(&only.name)),
            _ => String::new(),
        };
        html.push_str(r#"<span class="service-alerts">"#);
        for (count, label, state, tone) in exceptions(&board.services) {
            if count > 0 {
                let _ = write!(
                    html,
                    r#"<span class="service-alert {tone}"><span class="service-tally">{}{count} {label}</span>{named}</span> "#,
                    mark(state)
                );
            }
        }
        html.push_str("</span>");
    }
    let totals: Vec<String> = [
        (healthy(HostdashState::Running), "running"),
        (healthy(HostdashState::Ok), "last run OK"),
    ]
    .into_iter()
    .filter(|(count, _)| *count != 0)
    .map(|(count, label)| format!("{count} {label}"))
    .collect();
    if !totals.is_empty() {
        let _ = write!(
            html,
            r#"<span class="service-totals"><span>{}</span></span>"#,
            totals.join(" ·</span> <span>")
        );
    }
    html
}

fn strip_lights(
    board: &HostdashSnapshot,
    fresh: bool,
    age: &str,
    budget: Option<usize>,
) -> Option<String> {
    let mut lights = String::new();
    for group in board.services.chunk_by(|a, b| a.group == b.group) {
        lights.push_str(r#"<span class="light-group">"#);
        if budget.is_some() {
            // The parent already hides the lamps from assistive technology.
            // Share the stroke attributes in CSS across all sprite references.
            let mark = group_mark(&group[0].group);
            let _ = write!(
                lights,
                r##"<svg class="group-mark"><use href="#i-{mark}"/></svg>"##
            );
        }
        for svc in group {
            let (state, label) = status(svc, fresh);
            let _ = write!(
                lights,
                r#"<span data-service-light class="service-light" data-state="{state}""#
            );
            if budget.is_some() {
                let _ = write!(
                    lights,
                    r#" title="{} · {} · {label} · {age} ago""#,
                    e(&svc.group),
                    e(&svc.name)
                );
            }
            lights.push_str("></span>");
        }
        lights.push_str("</span> ");
        if budget.is_some_and(|max| lights.len() > max) {
            return None;
        }
    }
    Some(lights)
}

pub(super) fn strip(base: &PublicBasePath, view: &FleetView, row: &HostRow) -> String {
    let Some(board) = snapshot(row) else {
        return if configured(row) {
            format!(
                r#"<span class="sub service-absent">{}No service report</span>"#,
                icon("unknown", "")
            )
        } else {
            String::new()
        };
    };
    let ttl = seconds_left(row, view.now);
    let age = short_span(view.now.saturating_sub(board.generated).max(0) as u64);
    // Two copies (table and phone) share three quarters of the response
    // budget. Preserve every light and the link to the full names even if
    // unusually long, heavily escaped labels exhaust this host's share.
    let budget = crate::MAX_RENDERED_RESPONSE_BYTES * 3 / 8 / view.rows.len().max(1);
    let lights = strip_lights(board, ttl > 0, &age, Some(budget))
        .or_else(|| strip_lights(board, ttl > 0, &age, None))
        .expect("compact lights have no optional text budget");
    format!(
        r#"<a class="service-strip" data-service-strip data-service-ttl="{ttl}" href="{}#services"><span class="lights" aria-hidden="true">{lights}</span><span class="sr">{} services, </span><span class="service-summary" data-service-summary>{}</span></a>"#,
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
        r#"<nav class="host-switch" aria-label="Host navigation"><a class="fleet-return" href="{}#hosts">Fleet</a><a href="{}" rel="prev" aria-label="Previous host" title="Previous host · {}">{}</a><select data-choose-host aria-label="Choose host" hidden>{options}</select><a href="{}" rel="next" aria-label="Next host" title="Next host · {}">{}</a></nav>"#,
        e(base.home()),
        host_href(base, prev),
        e(prev),
        icon("back", ""),
        host_href(base, next),
        e(next),
        icon("arrow-right", "")
    )
}

pub(super) fn detail(view: &FleetView, row: &HostRow) -> String {
    let security = row.security(view);
    let count = security.affected();
    // Each separator stays with the words before it, whatever the font.
    let pending = if view.data.is_none() {
        "<span>Watched CVEs · Watchlist unavailable</span>".to_string()
    } else if security.unknown > 0 {
        format!(
            "<span>Watched CVEs · {count} open ·</span> <span>{} unverified</span>",
            security.unknown
        )
    } else {
        format!("<span>Watched CVEs · {count} open</span>")
    };
    let local = row
        .board_link
        .as_deref()
        .map(|url| {
            format!(
                r#"<a class="textlink" rel="noreferrer noopener" href="{}">Open locally{}</a>"#,
                e(url),
                icon("external", "")
            )
        })
        .unwrap_or_default();
    let mut html = format!(
        r##"<section id="services" data-board class="card service-board" aria-label="HostDash services"><div class="card-head"><h2>Services</h2><a class="board-cves" href="#watched">{pending}</a>{local}</div>"##
    );
    let Some(board) = snapshot(row) else {
        let _ = write!(
            html,
            r#"<p class="none service-absent">{}No service report</p></section>"#,
            icon("unknown", "")
        );
        return html;
    };
    let ttl = seconds_left(row, view.now);
    let age = short_span(view.now.saturating_sub(board.generated).max(0) as u64);
    // The search comes first so that nothing the report changes can move it.
    let _ = write!(
        html,
        r#"<div data-service-ttl="{ttl}"><div class="service-bar"><label class="board-search">{}<input hidden type="search" aria-label="Search services" placeholder="Search services" data-service-search></label><div class="service-status"><strong class="service-summary" data-service-summary>{}</strong><p><span>Reported by the host ·</span> <span>{} ago</span></p></div></div><div class="service-groups">"#,
        icon("search", ""),
        summary(board, ttl > 0),
        e(&age),
    );
    // Preserve the host's group and service order.
    for group in board.services.chunk_by(|a, b| a.group == b.group) {
        // A heading counts its group's exceptions by their marks alone; the
        // summary above spells the words out. An expired report claims none.
        let mut alerts = String::new();
        for (count, label, state, tone) in exceptions(group) {
            if count > 0 && ttl > 0 {
                let _ = write!(
                    alerts,
                    r#"<span class="service-alert {tone}">{}{count}<span class="sr"> {label}</span></span>"#,
                    mark(state)
                );
            }
        }
        if !alerts.is_empty() {
            alerts = format!(r#"<span class="service-alerts" data-service-alerts>{alerts}</span>"#);
        }
        let _ = write!(
            html,
            r#"<div class="service-group"><div class="service-heading">{}<h3>{}</h3>{alerts}<span data-service-count aria-hidden="true">{}</span></div><ul>"#,
            icon(group_mark(&group[0].group), "group-mark"),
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

#[cfg(test)]
mod tests {
    use super::group_mark;

    #[test]
    fn section_marks_follow_whole_words_in_display_order() {
        for (name, mark) in [
            ("Build agents", "package"),
            ("OPS", "grid"),
            ("Agent pool", "grid"),
            ("Betrieb", "grid"),
            ("Documentation", "data-file"),
            ("Platforms", "server"),
            ("Messaging", "beacon"),
            ("Outdoor cameras", "eye"),
            ("Hausautomation", "group-home"),
            ("Zuhause + Audio", "group-home"),
            ("Workshops", "group-other"),
        ] {
            assert_eq!(group_mark(name), mark, "{name}");
        }
    }
}
