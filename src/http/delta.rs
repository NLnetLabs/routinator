//! Handles endpoints related to output of payload deltas.

use std::str::FromStr;
use std::sync::Arc;
use chrono::{DateTime, Utc};
use rpki::rtr::Serial;
use rpki::rtr::payload::{Aspa, RouteOrigin, RouterKey};
use rpki::rtr::server::NotifySender;
use crate::payload::{PayloadDelta, PayloadSnapshot, SharedHistory};
use crate::utils::date::format_iso_date;
use crate::utils::json::JsonBuilder;
use super::request::Request;
use super::response::{ContentType, Response, ResponseBuilder};

//------------ handle_get_or_head --------------------------------------------

pub async fn handle_get_or_head(
    req: Request,
    history: &SharedHistory,
) -> Result<Response, Request> {
    if req.uri().path() != "/json-delta" {
        return Err(req)
    }
    let history = history.read();

    if !history.is_active() {
        return Ok(Response::initial_validation(true))
    }

    let version = match version_from_query(req.uri().query()) {
        Ok(version) => version,
        Err(response) => return Ok(response)
    };

    if req.is_head() {
        return Ok(
            ResponseBuilder::ok().content_type(ContentType::JSON).empty()
        )
    }

    // We are past initial validation so there is a creation time, so any
    // fallback here is fine.
    let created = history.created().unwrap_or(Utc::now());

    if let Some((session, serial)) = version {
        if session == history.session() {
            if let Some(delta) = history.delta_since(serial) {
                return Ok(handle_delta(
                    session, serial, history.serial(), delta, created
                ))
            }
        }
    }

    let snapshot = match history.current() {
        Some(snapshot) => snapshot,
        None => return Ok(Response::initial_validation(true)),
    };
    Ok(handle_reset(history.session(), history.serial(), snapshot, created))
}

fn handle_delta(
    session: u64, from_serial: Serial, to_serial: Serial,
    delta: Arc<PayloadDelta>, created: DateTime<Utc>,
) -> Response {
    ResponseBuilder::ok().content_type(
        ContentType::JSON
    ).stream_buffered(move |target| {
        JsonBuilder::stream(target, async move |target| {
            delta_json(
                target, session, from_serial, to_serial, delta, created
            ).await
        })
    })
}

fn handle_reset(
    session: u64, to_serial: Serial, snapshot: Arc<PayloadSnapshot>,
    created: DateTime<Utc>,
) -> Response {
    ResponseBuilder::ok().content_type(
        ContentType::JSON
    ).stream_buffered(move |target| {
        JsonBuilder::stream(target, async move |target| {
            snapshot_json(
                target, session, to_serial, snapshot, created
            ).await
        })
    })
}


//------------ handle_notify_get_or_head -------------------------------------

pub async fn handle_notify_get_or_head(
    req: Request,
    history: &SharedHistory,
    notify: &NotifySender,
) -> Result<Response, Request> {
    if req.uri().path() != "/json-delta/notify" {
        return Err(req)
    }

    let wait = match need_wait(&req, history) {
        Ok(wait) => wait,
        Err(resp) => return Ok(resp),
    };

    if wait {
        notify.subscribe().recv().await;
    }

    if req.is_head() {
        Ok(
            ResponseBuilder::ok().content_type(ContentType::JSON).empty()
        )
    }
    else {
        let (session, serial) = history.read().session_and_serial();
        Ok(
            ResponseBuilder::ok().content_type(ContentType::JSON).body(
                JsonBuilder::build(|json| {
                    json.member_raw("session", session);
                    json.member_raw("serial", serial);
                })
            )
        )
    }
}

#[allow(clippy::result_large_err)]
fn need_wait(
    req: &Request,
    history: &SharedHistory,
) -> Result<bool, Response> {
    let version = match version_from_query(req.uri().query())? {
        Some(version) => version,
        None => return Ok(false),
    };

    Ok(history.read().session_and_serial() == version)
}


//------------ delta_json ----------------------------------------------------

async fn delta_json(
    target: &mut JsonBuilder<'_>,
    session: u64, from_serial: Serial, to_serial: Serial,
    delta: Arc<PayloadDelta>, created: DateTime<Utc>,
) {
    target.member_raw("reset", "false");
    target.member_str("session", session);
    target.member_raw("serial", to_serial);
    target.member_raw("fromSerial", from_serial);
    target.member_raw("generated", created.timestamp());
    target.member_str("generatedTime", format_iso_date(created));
    target.member_array_async("announced", async |target| {
        for origin in delta.announced_origins() {
            origin_json(target, origin);
            target.flush_buf().await;
        }
        for key in delta.announced_router_keys() {
            router_key_json(target, key);
            target.flush_buf().await;
        }
        for aspa in delta.announced_aspas() {
            aspa_json(target, aspa);
            target.flush_buf().await;
        }
    }).await;
    target.member_array_async("withdrawn", async |target| {
        for origin in delta.withdrawn_origins() {
            origin_json(target, origin);
            target.flush_buf().await;
        }
        for key in delta.withdrawn_router_keys() {
            router_key_json(target, key);
            target.flush_buf().await;
        }
        for aspa in delta.withdrawn_aspas() {
            aspa_json(target, aspa);
            target.flush_buf().await;
        }
    }).await;

    let _ = delta;
}



//------------ snapshot_json -------------------------------------------------

async fn snapshot_json(
    target: &mut JsonBuilder<'_>,
    session: u64,
    to_serial: Serial,
    snapshot: Arc<PayloadSnapshot>,
    created: DateTime<Utc>,
) {
    target.member_raw("reset", "true");
    target.member_str("session", session);
    target.member_raw("serial", to_serial);
    target.member_raw("generated", created.timestamp());
    target.member_str("generatedTime", format_iso_date(created));
    target.member_array_async("announced", async |target| {
        for (origin, _) in snapshot.origins() {
            origin_json(target, origin);
            target.flush_buf().await;
        }
        for (key, _) in snapshot.router_keys() {
            router_key_json(target, key);
            target.flush_buf().await;
        }
        for (aspa, _) in snapshot.aspas() {
            aspa_json(target, aspa);
            target.flush_buf().await;
        }
    }).await;
}


//------------ JSON for payload items ----------------------------------------

fn origin_json(
    target: &mut JsonBuilder<'_>,
    origin: RouteOrigin,
) {
    target.array_object(|target| {
        target.member_str("type", "routeOrigin");
        target.member_str("asn", origin.asn);
        target.member_str(
            "prefix",
            format_args!(
                "{}/{}",
                origin.prefix.addr(), origin.prefix.prefix_len()
            )
        );
        target.member_raw("maxLength", origin.prefix.resolved_max_len());
    })
}

fn router_key_json(
    target: &mut JsonBuilder<'_>,
    key: &RouterKey,
) {
    target.array_object(|target| {
        target.member_str("type", "routerKey");
        target.member_str("keyIdentifier", key.key_identifier);
        target.member_str("asn", key.asn);
        target.member_str("keyInfo", &key.key_info);
    })
}

fn aspa_json(
    target: &mut JsonBuilder<'_>,
    aspa: &Aspa,
) {
    target.array_object(|target| {
        target.member_str("type", "aspa");
        target.member_str("customerAsn", aspa.customer);
        target.member_array("providerAsns", |target| {
            for asn in aspa.providers.iter() {
                target.array_str(asn);
            }
        })
    })
}


//------------ Helpers -------------------------------------------------------

#[allow(clippy::result_large_err)]
fn version_from_query(
    query: Option<&str>
) -> Result<Option<(u64, Serial)>, Response> {
    let query = match query {
        Some(query) => query,
        None => return Ok(None)
    };
    let mut session = None;
    let mut serial = None;

    for (key, value) in form_urlencoded::parse(query.as_ref()) {
        if key == "session" {
            if session.is_some() {
                return Err(Response::bad_request(
                    true, "duplicate 'session' argument in query"
                ));
            }
            session = Some(u64::from_str(&value).map_err(|_| {
                Response::bad_request(
                    true, "invalid 'session' argument in query"
                )
            })?);
        }
        else if key == "serial" {
            if serial.is_some() {
                return Err(Response::bad_request(
                    true, "duplicate 'serial' argument in query"
                ));
            }
            serial = Some(Serial::from_str(&value).map_err(|_| {
                Response::bad_request(
                    true, "invalid 'serial' argument in query"
                )
            })?);
        }
        else {
            return Err(Response::bad_request(
                true, format_args!("unexpected argument '{key}' in query")
            ));
        }
    }
    match (session, serial) {
        (Some(session), Some(serial)) => Ok(Some((session, serial))),
        (None, None) => Ok(None),
        (Some(_), None) => {
            Err(Response::bad_request(
                true, "missing 'serial' argument in query"
            ))
        }
        (None, Some(_)) => {
            Err(Response::bad_request(
                true, "missing 'session' argument in query"
            ))
        }
    }
}

