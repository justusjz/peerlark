//! Answers the app's requests: each on a thread of its own, since some
//! take long (a password for polkit, an enrollment server).

use std::{
    collections::HashMap,
    io::{self, BufRead, BufReader, Read, Write},
    sync::{Arc, Mutex, MutexGuard},
    thread,
    time::{Duration, Instant},
};

use super::{
    api::{Join, MAX_REQUEST, Network, Networks, Request, Response, State},
    auth::{self, Level},
    network,
    nodes::{self, Nodes},
    store,
};
use crate::{
    enroll::{
        cli::{hostname, platform},
        embedded::{self, Enrolling, Progress},
        message::{hex, same_origin},
    },
    node::{api::Request as NodeRequest, networks},
    sys::service::{Listener, Stream, User},
};

/// How long a client may take to send its request, or to take the answer.
const TIMEOUT: Duration = Duration::from_secs(5);
/// Most requests of one user at the same time: others still get through.
const PER_USER: usize = 16;
/// The same for clients whom we don't know at all until we've read their
/// request: only as long as they take to send it.
const UNKNOWN: usize = 64;
/// Enrollments that wait for a code or approval: how many, of one user and
/// in all, and for how long.
const MAX_JOINS_PER_USER: usize = 4;
const MAX_JOINS: usize = 64;
const JOIN_LIFETIME: Duration = Duration::from_secs(24 * 3600);
/// Longest name of a user's for a network.
const MAX_LABEL: usize = 64;

pub struct Server {
    nodes: Nodes,
    /// Held while changing networks' files, one change at a time.
    changes: Mutex<()>,
    joins: Mutex<HashMap<String, PendingJoin>>,
    /// Requests being answered, by user.
    busy: Mutex<HashMap<String, usize>>,
    /// Whether Weft's resolver can run, for a moment: it takes a look at
    /// the system.
    resolver: Mutex<Option<(Instant, Option<String>)>>,
}

struct PendingJoin {
    /// Only for whoever started it.
    user: String,
    since: Instant,
    machine: bool,
    /// (None while a request talks to the server.)
    enrolling: Option<Enrolling>,
}

/// Reads all have to be done by `until`: a client that sends a byte every few
/// seconds doesn't keep its place, which others may need.
struct Until<'a> {
    stream: &'a mut Stream,
    until: Instant,
}

impl Read for Until<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let left = self.until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "request too slow"));
        }
        self.stream.set_timeout(left)?;
        self.stream.read(buf)
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

impl Server {
    pub fn new(nodes: Nodes) -> Server {
        Server {
            nodes,
            changes: Mutex::default(),
            joins: Mutex::default(),
            busy: Mutex::default(),
            resolver: Mutex::default(),
        }
    }

    /// Doesn't return.
    pub fn serve(self: &Arc<Server>, listener: &Listener) -> ! {
        loop {
            let (stream, user) = match listener.accept() {
                Ok(client) => client,
                Err(e) => {
                    if e.kind() != io::ErrorKind::ConnectionAborted {
                        crate::limited!(log::Level::Error, error:% = e; "can't accept a connection");
                        // e.g. out of file descriptors: don't spin
                        thread::sleep(Duration::from_millis(200));
                    }
                    continue;
                }
            };
            let id = match &user {
                Some(user) => user.id.clone(),
                // not known for sure until the request is read (Windows):
                // counted as the user whose process connected, so that
                // nobody takes up the places of everyone else
                None => match stream.early_id() {
                    Ok(id) => id.unwrap_or_default(),
                    Err(e) => {
                        log::debug!(error:% = e; "a client that can't be told");
                        continue;
                    }
                },
            };
            if !self.begin(&id) {
                continue;
            }
            let server = self.clone();
            let spawned = thread::Builder::new().name("request".into()).spawn({
                let id = id.clone();
                move || {
                    if let Err(e) = server.answer(stream, user, &id) {
                        log::debug!(error:% = e; "no answer");
                    }
                }
            });
            if let Err(e) = spawned {
                log::error!(error:% = e; "can't start a thread");
                self.done(&id);
            }
        }
    }

    /// Count a request of the user's (empty: not known yet), if there may be
    /// one more.
    fn begin(&self, user: &str) -> bool {
        let most = if user.is_empty() { UNKNOWN } else { PER_USER };
        let mut busy = lock(&self.busy);
        let requests = busy.entry(user.to_owned()).or_default();
        if *requests >= most {
            drop(busy);
            crate::limited!(
                log::Level::Warn, user = user; "too many requests of a user at the same time"
            );
            return false;
        }
        *requests += 1;
        true
    }

    fn done(&self, user: &str) {
        let mut busy = lock(&self.busy);
        if let Some(requests) = busy.get_mut(user) {
            *requests -= 1;
            if *requests == 0 {
                busy.remove(user);
            }
        }
    }

    /// Stop what stops with the service.
    pub fn stop(&self) {
        self.nodes.stop();
    }

    /// `id`: what the request was counted as; ends with it.
    fn answer(&self, mut stream: Stream, user: Option<User>, id: &str) -> io::Result<()> {
        let mut line = zeroize::Zeroizing::new(Vec::new());
        let until = Until {
            stream: &mut stream,
            until: Instant::now() + TIMEOUT,
        };
        let received = BufReader::new(until.take(MAX_REQUEST)).read_until(b'\n', &mut line);
        let received = received.and_then(|_| stream.set_timeout(TIMEOUT));
        let user = received.and_then(|_| user.map_or_else(|| stream.user(), Ok));
        let user = match user {
            Ok(user) if user.id != id => {
                // known only now
                self.done(id);
                if !self.begin(&user.id) {
                    return Ok(());
                }
                user
            }
            Ok(user) => user,
            Err(e) => {
                self.done(id);
                return Err(e);
            }
        };
        let result = self.respond(stream, &user, &mut line);
        self.done(&user.id);
        result
    }

    fn respond(&self, mut stream: Stream, user: &User, line: &mut Vec<u8>) -> io::Result<()> {
        if line.pop() != Some(b'\n') {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "an incomplete request",
            ));
        }
        let response = match serde_json::from_slice::<Request>(line) {
            Ok(request) => self.handle(user, request),
            Err(e) => Response::error(format!("invalid request: {e}")),
        };
        let mut text = serde_json::to_vec(&response).map_err(io::Error::other)?;
        text.push(b'\n');
        stream.write_all(&text)
    }

    pub(super) fn handle(&self, user: &User, request: Request) -> Response {
        let (level, ask) = needs(&request);
        let operators = store::operators().unwrap_or_else(|e| {
            log::error!("{e}");
            Vec::new()
        });
        if !auth::may(user, &operators, level, ask) {
            return Response {
                denied: true,
                ..Response::error(auth::denied(level).to_string())
            };
        }
        if level > Level::Use && !matches!(request, Request::Unlock) {
            log::info!(user = user.id.as_str(), request = name(&request); "changing the networks");
        }
        self.carry_out(user, &operators, request)
            .unwrap_or_else(|e| Response::error(e.to_string()))
    }

    fn carry_out(
        &self,
        user: &User,
        operators: &[String],
        request: Request,
    ) -> io::Result<Response> {
        match request {
            Request::Networks => Ok(Response {
                networks: Some(Networks {
                    version: env!("CARGO_PKG_VERSION").into(),
                    manage: auth::may(user, operators, Level::Manage, false),
                    unlock: auth::can_ask(),
                    user: user.id.clone(),
                    networks: self.networks()?,
                }),
                ..Response::ok()
            }),
            Request::Unlock => Ok(Response::ok()),
            Request::Status { network } => {
                let answer = nodes::ask(&network, |_| NodeRequest::Status)?;
                Ok(Response {
                    status: answer.status,
                    ..Response::ok()
                })
            }
            Request::Log { network } => {
                known(&network)?;
                Ok(Response {
                    log: Some(self.nodes.log(&network)?),
                    ..Response::ok()
                })
            }
            Request::Connect { network } => {
                known(&network)?;
                let _changing = lock(&self.changes);
                self.nodes.connect(&network)?;
                Ok(Response::ok())
            }
            Request::Disconnect { network } => {
                known(&network)?;
                let _changing = lock(&self.changes);
                self.nodes.disconnect(&network)?;
                Ok(Response::ok())
            }
            Request::Refresh { network } => {
                let answer = nodes::ask(&network, |network| NodeRequest::Refresh { network })?;
                Ok(Response {
                    refreshed: answer.refreshed,
                    ..Response::ok()
                })
            }
            Request::Reauth { network } => {
                let (_, server) = network::enrollment(&network)?;
                let answer = nodes::ask(&network, |network| NodeRequest::Reauth { network })?;
                let url = answer.url.unwrap_or_default();
                // the node may be compromised, and would send the user to a
                // page of its choice (as `weft reauth`)
                if !same_origin(&server, &url) {
                    return Err(io::Error::other(
                        "the node's sign-in page isn't on the enrollment server",
                    ));
                }
                Ok(Response {
                    url: Some(url),
                    ..Response::ok()
                })
            }
            Request::ReauthCode { network, code } => {
                let answer = nodes::request_node(&network, |network| NodeRequest::ReauthCode {
                    network,
                    code,
                })?;
                Ok(Response {
                    ok: answer.ok,
                    error: answer.error,
                    again: answer.again,
                    ..Response::default()
                })
            }
            Request::Join { invite, machine } => {
                let (enrolling, progress) =
                    embedded::enroll(invite.trim(), &hostname(), platform(), machine)
                        .map_err(io::Error::other)?;
                self.go_on(user, machine, enrolling, progress, None)
            }
            Request::JoinCode { join, code } => self.join_code(user, &join, code.as_deref()),
            Request::JoinCancel { join } => {
                let mut joins = lock(&self.joins);
                if joins.get(&join).is_some_and(|j| j.user == user.id) {
                    joins.remove(&join);
                }
                Ok(Response::ok())
            }
            Request::Decide {
                network,
                offers,
                accept,
            } => {
                let _changing = lock(&self.changes);
                let taken = match accept {
                    true => self.taken(&network, &offers),
                    false => Vec::new(),
                };
                network::decide(&network, &offers, accept)?;
                for zone in taken {
                    network::take_zone(&network, &zone, &networks::together()?)?;
                }
                self.reload(&network)
            }
            Request::AddRule {
                network,
                proto,
                port,
                groups,
            } => {
                let _changing = lock(&self.changes);
                network::add_rule(&network, &proto, port.as_deref(), groups.as_deref())?;
                self.reload(&network)
            }
            Request::RemoveRule {
                network,
                index,
                rule,
            } => {
                let _changing = lock(&self.changes);
                network::remove_rule(&network, index, &rule)?;
                self.reload(&network)
            }
            Request::Rename { network, label } => {
                known(&network)?;
                let label = label.trim();
                if label.chars().count() > MAX_LABEL || label.chars().any(char::is_control) {
                    return Err(io::Error::other(format!(
                        "a name has at most {MAX_LABEL} characters"
                    )));
                }
                let _changing = lock(&self.changes);
                // without one, the network's own again
                store::set_label(&network, Some(label).filter(|l| !l.is_empty()))?;
                Ok(Response::ok())
            }
            Request::Delete { network } => {
                known(&network)?;
                let _changing = lock(&self.changes);
                self.nodes.disconnect(&network)?;
                network::delete(&network)?;
                store::set_label(&network, None)?;
                Ok(Response::ok())
            }
            Request::Import { label, text } => {
                let _changing = lock(&self.changes);
                let network = network::import(&label, &text)?;
                store::set_label(&network, Some(label.trim()).filter(|l| !l.is_empty()))?;
                Ok(done(network))
            }
        }
    }

    fn networks(&self) -> io::Result<Vec<Network>> {
        let names = networks::list()?;
        let labels = store::labels()?;
        let runs = self.nodes.states(&names)?;
        let describe = |name: &String| {
            let mut network = network::describe(name, labels.get(name), self.no_resolver());
            let Some(run) = runs.get(name) else {
                return network;
            };
            network.state = run.state;
            network.autostart = run.autostart;
            if run.state == State::Failed {
                network.error = run.error.clone().or(network.error.take());
            }
            if run.state == State::Connected {
                match nodes::ask(name, |_| NodeRequest::Status) {
                    Ok(answer) => {
                        if let Some(status) = answer.status {
                            running(&mut network, &status);
                        }
                    }
                    // starting, or waiting for a certificate (which it
                    // says), or left out while the node is in others
                    Err(e) => {
                        let removed = network.enrollment.as_ref().is_some_and(|e| e.removed);
                        network.state = match removed {
                            true => State::Failed,
                            false => State::Connecting,
                        };
                        if e.kind() == io::ErrorKind::Other {
                            network.error = Some(e.to_string());
                        }
                    }
                }
            }
            network
        };
        Ok(names.iter().map(describe).collect())
    }

    /// Of `offers`, the DNS zones that another network in the same node has.
    fn taken(&self, network: &str, offers: &[String]) -> Vec<String> {
        let status = nodes::ask(network, |_| NodeRequest::Status).ok();
        let enrollment = status.and_then(|answer| answer.status?.enrollment);
        let zones = enrollment.map(|e| e.zones).unwrap_or_default();
        let taken = zones.into_iter().filter(|z| z.taken_by.is_some());
        taken
            .map(|z| z.zone)
            .filter(|z| offers.contains(z))
            .collect()
    }

    fn no_resolver(&self) -> Option<String> {
        const LIFETIME: Duration = Duration::from_secs(30);
        let mut resolver = lock(&self.resolver);
        match &*resolver {
            Some((at, answer)) if at.elapsed() < LIFETIME => answer.clone(),
            _ => {
                let answer = crate::node::resolver::check().err();
                *resolver = Some((Instant::now(), answer.clone()));
                answer
            }
        }
    }

    /// Have the network's node, if it runs, read what was changed.
    fn reload(&self, network: &str) -> io::Result<Response> {
        let runs = self.nodes.states(&[network.to_owned()])?;
        if runs.get(network).map(|r| r.state) != Some(State::Connected) {
            return Ok(Response::ok());
        }
        match nodes::ask(network, |_| NodeRequest::Reload) {
            Ok(_) => Ok(Response::ok()),
            Err(e) => Err(io::Error::other(format!(
                "stored, but the running network couldn't take it: {e}"
            ))),
        }
    }

    fn join_code(&self, user: &User, join: &str, code: Option<&str>) -> io::Result<Response> {
        let gone = || io::Error::other("joining was interrupted: start again");
        let (mut enrolling, machine) = {
            let mut joins = lock(&self.joins);
            let pending = joins
                .get_mut(join)
                .filter(|j| j.user == user.id)
                .ok_or_else(gone)?;
            let enrolling = pending
                .enrolling
                .take()
                .ok_or_else(|| io::Error::other("the last code is still being checked"))?;
            (enrolling, pending.machine)
        };
        match enrolling.collect(code) {
            Ok(progress) => self.go_on(user, machine, enrolling, progress, Some(join)),
            Err(e) if e.again => {
                if let Some(pending) = lock(&self.joins).get_mut(join) {
                    pending.enrolling = Some(enrolling);
                }
                Ok(Response {
                    again: true,
                    ..Response::error(e.message)
                })
            }
            Err(e) => {
                lock(&self.joins).remove(join);
                Err(io::Error::other(e.message))
            }
        }
    }

    /// What became of an enrollment: a network, or it waits as `join` (a
    /// new one, if it isn't there yet).
    fn go_on(
        &self,
        user: &User,
        machine: bool,
        enrolling: Enrolling,
        progress: Progress,
        join: Option<&str>,
    ) -> io::Result<Response> {
        if let Progress::Done(state) = &progress {
            if let Some(join) = join {
                lock(&self.joins).remove(join);
            }
            let _changing = lock(&self.changes);
            return Ok(done(network::create(state, machine)?));
        }
        let mut joins = lock(&self.joins);
        joins.retain(|_, j| j.since.elapsed() < JOIN_LIFETIME);
        let id = match join {
            Some(join) => {
                // canceled in the meantime?
                let pending = joins
                    .get_mut(join)
                    .ok_or_else(|| io::Error::other("joining was canceled"))?;
                pending.enrolling = Some(enrolling);
                join.to_owned()
            }
            None => {
                // a new one takes the place of the user's own oldest, never
                // of someone else's, who may be signing in right now
                let own = || joins.iter().filter(|(_, j)| j.user == user.id);
                if own().count() >= MAX_JOINS_PER_USER || joins.len() >= MAX_JOINS {
                    let oldest = own().min_by_key(|(_, j)| j.since);
                    let Some(oldest) = oldest.map(|(id, _)| id.clone()) else {
                        return Err(io::Error::other(
                            "too many enrollments are waiting on this computer: try again later",
                        ));
                    };
                    joins.remove(&oldest);
                }
                let mut random = [0; 16];
                aws_lc_rs::rand::fill(&mut random)
                    .map_err(|_| io::Error::other("system randomness unavailable"))?;
                let id = hex(&random);
                let pending = PendingJoin {
                    user: user.id.clone(),
                    since: Instant::now(),
                    machine,
                    enrolling: Some(enrolling),
                };
                joins.insert(id.clone(), pending);
                id
            }
        };
        let step = match progress {
            Progress::SignIn(url) => Join::SignIn { join: id, url },
            _ => Join::Waiting { join: id },
        };
        Ok(Response {
            join: Some(step),
            ..Response::ok()
        })
    }
}

fn done(network: String) -> Response {
    Response {
        join: Some(Join::Done { network }),
        ..Response::ok()
    }
}

/// What the running node knows better than the files.
fn running(network: &mut Network, status: &super::api::Status) {
    network.device = status.node.name.clone();
    network.addresses = status.node.addresses.clone();
    network.groups = status.node.groups.clone();
    network.expires = Some(status.node.certificate_expires).filter(|&e| e != u64::MAX);
    if let Some(failed) = &status.reload_failed {
        network.error = Some(failed.error.clone());
    }
    if let (Some(ours), Some(theirs)) = (&mut network.enrollment, &status.enrollment) {
        ours.sign_in = theirs.sign_in;
        ours.machine = theirs.machine;
        ours.notices = theirs.notices.clone();
        ours.routes = theirs.routes.clone();
        ours.segments = theirs.segments.clone();
        ours.zones = theirs.zones.clone();
    }
}

fn known(network: &str) -> io::Result<()> {
    networks::config(network).map(|_| ())
}

/// What `request` needs, and whether the user did something for it, so
/// that the system may ask them for a password.
fn needs(request: &Request) -> (Level, bool) {
    match request {
        Request::Networks | Request::Status { .. } | Request::Log { .. } => (Level::Use, false),
        Request::Connect { .. }
        | Request::Disconnect { .. }
        | Request::Refresh { .. }
        | Request::Reauth { .. }
        | Request::ReauthCode { .. } => (Level::Use, true),
        Request::Unlock
        | Request::Join { .. }
        | Request::JoinCode { .. }
        | Request::Decide { .. }
        | Request::AddRule { .. }
        | Request::RemoveRule { .. }
        | Request::Rename { .. }
        | Request::Delete { .. } => (Level::Manage, true),
        Request::JoinCancel { .. } => (Level::Manage, false),
        Request::Import { .. } => (Level::Administer, true),
    }
}

/// For the log.
fn name(request: &Request) -> &'static str {
    match request {
        Request::Join { .. } => "join",
        Request::JoinCode { .. } => "join (code)",
        Request::JoinCancel { .. } => "join (canceled)",
        Request::Decide { .. } => "decide",
        Request::AddRule { .. } => "add rule",
        Request::RemoveRule { .. } => "remove rule",
        Request::Rename { .. } => "rename",
        Request::Delete { .. } => "delete",
        Request::Import { .. } => "import",
        _ => "use",
    }
}
