//! Enrollment for an app that keeps the state itself (the Android and
//! iOS apps):
//! the state is one text (`State`) the app stores where it likes
//! (encrypted), and hands back to start a node or the
//! enrollment thread. Like the sandboxed node's parent (see
//! `node::privsep`), the app learns of every change before it's used: the
//! enrollment thread sends it the new state as an `Event::Store`, and goes
//! on once the app answered that it stored it.
//!
//! A `State` holds the bundle, the key and, during a renewal, the new key:
//! the files of a state directory (see `enroll::state`), as PEM blocks in
//! that order. Changes keep the directory's order of writes (the new key
//! before the Renew, the new certificate's bundle and the key together),
//! but every change replaces the whole text, so there's nothing to finish
//! after a crash.

use std::{
    collections::BTreeMap,
    io,
    path::{Path, PathBuf},
};

use crossbeam_channel::{Receiver, Sender, bounded};
use zeroize::Zeroizing;

use crate::{
    controlplane::sign::SigningKey,
    enroll::{
        agent::{self, Command, Store},
        client::{self, Client, Error, Pending},
        https::Https,
        message::{ErrorCode, Invite, Notice, SignedBundle, hex, normalize_handback_code},
        state,
    },
    node::{
        config::Config,
        files::{LABEL_PRIVATE_KEY, decode_key, encode_key},
        now,
    },
};

pub use crate::enroll::agent::Refreshed;

/// The enrolled device's state: an opaque text for the app (secret: it
/// holds the key).
pub struct State {
    text: Zeroizing<String>,
    bundle: SignedBundle,
}

impl State {
    /// Read a state the app stored.
    pub fn parse(text: &str) -> io::Result<State> {
        let invalid = |e: &str| io::Error::new(io::ErrorKind::InvalidData, format!("state: {e}"));
        let blocks = blocks(text);
        let bundle = blocks
            .first()
            .ok_or_else(|| invalid("no bundle"))
            .and_then(|b| state::decode_bundle(b))?;
        let keys = &blocks[1..];
        let removed = bundle.bundle().network.is_none();
        if keys.len() > 2 || (removed && !keys.is_empty()) || (!removed && keys.is_empty()) {
            return Err(invalid("unexpected keys"));
        }
        for key in keys {
            decode_key(LABEL_PRIVATE_KEY, key)?;
        }
        Ok(State {
            text: Zeroizing::new(text.to_owned()),
            bundle,
        })
    }

    fn new(bundle: &SignedBundle, key: Option<&str>, new_key: Option<&str>) -> State {
        let mut text = Zeroizing::new(state::encode_bundle(bundle));
        for key in key.into_iter().chain(new_key) {
            text.push_str(key);
        }
        State {
            text,
            bundle: bundle.clone(),
        }
    }

    pub fn text(&self) -> &str {
        &self.text
    }

    /// The key, and the new key during a renewal (PEM).
    fn keys(&self) -> (Option<Zeroizing<String>>, Option<Zeroizing<String>>) {
        let blocks = blocks(&self.text);
        let mut keys = blocks[1..].iter().map(|k| Zeroizing::new(k.to_string()));
        (keys.next(), keys.next())
    }

    /// The state after storing `bundle` (checked), as `state::store_bundle`
    /// would leave the directory: with the new key as the key once the
    /// certificate is for it, without keys after a removal.
    fn with_bundle(&self, bundle: &SignedBundle) -> State {
        let Some(network) = &bundle.bundle().network else {
            return State::new(bundle, None, None);
        };
        let (key, new_key) = self.keys();
        let certified = &network.certificate.tbs().public_key;
        match new_key {
            Some(new_key)
                if decode_key(LABEL_PRIVATE_KEY, &new_key)
                    .is_ok_and(|k| k.public_key() == certified) =>
            {
                State::new(bundle, Some(&new_key), None)
            }
            new_key => State::new(
                bundle,
                key.as_deref().map(|k| &**k),
                new_key.as_deref().map(|k| &**k),
            ),
        }
    }

    /// The state with a renewal's new key.
    fn with_new_key(&self, new_key: &SigningKey) -> State {
        let (key, _) = self.keys();
        State::new(
            &self.bundle,
            key.as_deref().map(|k| &**k),
            Some(&encode_key(LABEL_PRIVATE_KEY, new_key)),
        )
    }

    /// What the app shows about it.
    pub fn summary(&self) -> Summary {
        summary(&self.bundle)
    }

    /// Store a finished enrollment in the state directory `dir`, for the
    /// desktop's service (see `state::store_enrollment`).
    pub fn store(&self, dir: &Path, decisions: Option<&state::Decisions>) -> io::Result<()> {
        let (key, _) = self.keys();
        let key = key.ok_or_else(|| io::Error::other("the state has no key"))?;
        let key = decode_key(LABEL_PRIVATE_KEY, &key)?;
        state::store_enrollment(dir, &key, &self.bundle, decisions)
    }
}

/// What the app shows about an enrollment.
pub fn summary(signed: &SignedBundle) -> Summary {
    let bundle = signed.bundle();
    let network = bundle.network.as_ref();
    let tbs = network.map(|n| n.certificate.tbs());
    let network_name = state::network_name(signed);
    Summary {
        server: bundle.server.clone(),
        network: network_name.unwrap_or_default(),
        name: tbs.map(|t| t.name.clone()).unwrap_or_default(),
        addresses: tbs.map_or_else(Vec::new, |t| {
            t.addresses.iter().map(ToString::to_string).collect()
        }),
        groups: tbs.map_or_else(Vec::new, |t| t.groups.clone()),
        not_after: tbs.map_or(0, |t| t.not_after),
        valid: state::certificate_valid(signed, now()),
        removed: network.is_none(),
        machine: network.is_some_and(|n| n.machine.is_some()),
        notices: bundle.notices.clone(),
    }
}

impl Clone for State {
    fn clone(&self) -> State {
        State {
            text: self.text.clone(),
            bundle: self.bundle.clone(),
        }
    }
}

/// The PEM blocks of `text`, in order.
fn blocks(text: &str) -> Vec<&str> {
    let mut blocks = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find("-----BEGIN ") {
        let Some(end) = rest[start..].find("-----END ") else {
            break;
        };
        let end = start + end;
        let close = rest[end + 9..]
            .find("-----")
            .map_or(rest.len(), |i| end + 9 + i + 5);
        let close = rest[close..]
            .find('\n')
            .map_or(rest.len(), |i| close + i + 1);
        blocks.push(&rest[start..close]);
        rest = &rest[close..];
    }
    blocks
}

/// What the app shows about an enrollment.
pub struct Summary {
    pub server: String,
    /// The network's name: its CA's, as the server's setup names it
    /// (empty if the CA has none).
    pub network: String,
    /// The device's name, in its certificate.
    pub name: String,
    pub addresses: Vec<String>,
    pub groups: Vec<String>,
    /// When the certificate expires (Unix seconds).
    pub not_after: u64,
    /// Whether the certificate is valid now.
    pub valid: bool,
    /// The server removed the device.
    pub removed: bool,
    /// It's a machine: the server manages its firewall, routes and DNS
    /// zones.
    pub machine: bool,
    /// The bundle's notices (the newest).
    pub notices: Vec<Notice>,
}

/// What an invite says, for the user to confirm.
pub struct InviteInfo {
    pub server: String,
    /// The CA's fingerprint (hexadecimal), if the invite gives it.
    pub ca: Option<String>,
    /// Whether it has an enrollment code (otherwise the user signs in).
    pub code: bool,
    /// The device enrolls as a machine, whose firewall and routes the
    /// server manages: the user has to agree to that.
    pub machine: bool,
}

pub fn read_invite(text: &str) -> Result<InviteInfo, String> {
    let invite = Invite::parse(text)?;
    Ok(InviteInfo {
        server: invite.server,
        ca: invite.ca.map(|ca| hex(&ca)),
        code: invite.code.is_some(),
        machine: invite.machine,
    })
}

/// How an enrollment goes on.
// few of them, and short-lived
#[allow(clippy::large_enum_variant)]
pub enum Progress {
    Done(State),
    /// The user signs in there, and enters the code it shows.
    SignIn(String),
    /// Waiting for approval: collect again later (in a minute).
    Waiting,
}

/// Why `collect` failed: `again` if another code may be tried.
pub struct CollectError {
    pub message: String,
    pub again: bool,
}

/// An enrollment in progress (blocking calls: not on a UI thread).
pub struct Enrolling {
    client: Client<Https>,
    pending: Option<Pending>,
}

fn client() -> io::Result<Client<Https>> {
    Ok(Client::new(Https::system()?))
}

/// Start enrolling with `invite`, as `name` on `platform`, with a new key
/// of `weft enroll`'s default algorithm. `machine`: the user agreed to
/// enroll as a machine, which such an invite needs (and no other takes);
/// the app then keeps `machine_decisions` as the profile's decisions, from
/// the start.
pub fn enroll(
    invite: &str,
    name: &str,
    platform: &str,
    machine: bool,
) -> Result<(Enrolling, Progress), String> {
    let invite = Invite::parse(invite)?;
    if invite.machine != machine {
        return Err(match invite.machine {
            true => "this invite is for a machine managed by the server: that has to be confirmed",
            false => "this invite isn't for a machine",
        }
        .into());
    }
    let mut client = client().map_err(|e| e.to_string())?;
    // as `weft enroll`'s default
    let algorithm = crate::controlplane::sign::algorithm_from_name("mldsa65-p384").expect("known");
    let key = SigningKey::generate_for(algorithm).map_err(|e| format!("{e:?}"))?;
    let failed = |e: Error| format!("enrollment failed: {e}");
    match client
        .enroll(&invite, key, name, platform, now())
        .map_err(failed)?
    {
        client::Enrollment::Done { key, bundle } => {
            let key = encode_key(LABEL_PRIVATE_KEY, &key);
            let state = State::new(&bundle, Some(&key), None);
            let enrolling = Enrolling {
                client,
                pending: None,
            };
            Ok((enrolling, Progress::Done(state)))
        }
        client::Enrollment::Pending(pending) => {
            let progress = match &pending.url {
                Some(url) => Progress::SignIn(url.clone()),
                None => Progress::Waiting,
            };
            let enrolling = Enrolling {
                client,
                pending: Some(pending),
            };
            Ok((enrolling, progress))
        }
    }
}

impl Enrolling {
    /// Go on with the code the sign-in page showed (None: waiting for
    /// approval).
    pub fn collect(&mut self, code: Option<&str>) -> Result<Progress, CollectError> {
        let fail = |message: String, again| CollectError { message, again };
        let pending = self
            .pending
            .as_ref()
            .ok_or_else(|| fail("nothing to collect".into(), false))?;
        let code = match code {
            Some(code) => Some(
                normalize_handback_code(code)
                    .ok_or_else(|| fail("A code has 6 letters, e.g. ACDEFH.".into(), true))?,
            ),
            None => None,
        };
        match self.client.collect(pending, code.as_deref(), now()) {
            Ok(Some(bundle)) => {
                let key = encode_key(LABEL_PRIVATE_KEY, &pending.key);
                let state = State::new(&bundle, Some(&key), None);
                self.pending = None;
                Ok(Progress::Done(state))
            }
            Ok(None) => Ok(Progress::Waiting),
            Err(Error::Server {
                error: ErrorCode::Code,
                message,
                ..
            }) => Err(fail(message.unwrap_or_else(|| "Wrong code.".into()), true)),
            Err(e) => Err(fail(format!("enrollment failed: {e}"), false)),
        }
    }
}

/// The directory name an enrolled profile gives as `enrollment`: no
/// directory, the files come from the `State`.
const PLACEHOLDER: &str = "state";

/// A profile for an enrolled device: the local settings (no firewall
/// rules: everything outbound, inbound only replies and pings).
pub fn default_profile() -> String {
    format!("listen = \"[::]:0\"\nenrollment = \"{PLACEHOLDER}\"\n")
}

/// A profile the app keeps, for a node in its network: alone, or with other
/// profiles.
#[derive(Clone)]
pub struct Member {
    /// The app's name for it, for `Event`s and `Enrollment`'s commands: not
    /// empty, and each member's own.
    pub id: String,
    /// What messages about several networks call it.
    pub name: String,
    /// Its configuration (with `enrollment = "state"` if it's enrolled).
    pub profile: String,
    pub state: Option<State>,
    /// The user's decisions on what the network offers (the text of
    /// `accepted.toml`, see `decide`; none: none decided).
    pub routes: Option<String>,
}

/// The ID of the only member (see `Member::alone`).
pub const ALONE: &str = "alone";

impl Member {
    /// The only one there is.
    pub fn alone(profile: &str, state: &State, routes: Option<&str>) -> Member {
        Member {
            id: ALONE.into(),
            name: String::new(),
            profile: profile.into(),
            state: Some(state.clone()),
            routes: routes.map(String::from),
        }
    }
}

/// The configuration of `profile` (which says `enrollment = "state"`) with
/// `state` and the decisions `routes`, as `combined` for a single member.
pub fn config(profile: &str, state: &State, routes: Option<&str>) -> Result<Config, String> {
    combined(&[Member::alone(profile, state, routes)])
}

/// The configuration of one node in the networks of all `members`: as
/// `Config::read_files` reads state directories, whose names are the
/// members' IDs here. What the networks offer, and what became of it, is in
/// `offers` and `overview`; an enrolled one the node can't be in for now is
/// left out.
pub fn combined(members: &[Member]) -> Result<Config, String> {
    let mut configs = Vec::new();
    for (i, member) in members.iter().enumerate() {
        if member.id.is_empty() || members[..i].iter().any(|m| m.id == member.id) {
            return Err(format!("the profile ID {:?} is empty or taken", member.id));
        }
        let mut config = Config::parse(&member.profile)?;
        let enrolled = config.enrollment.as_deref() == Some(Path::new(PLACEHOLDER));
        if enrolled != member.state.is_some() {
            return Err(match enrolled {
                true => "the enrollment's state is missing".into(),
                false => format!("an enrolled profile has enrollment = \"{PLACEHOLDER}\""),
            });
        }
        if enrolled {
            config.enrollment = Some(PathBuf::from(&member.id));
        }
        configs.push((member.name.clone(), config));
    }
    let mut config = Config::combined(configs)?;
    let read = |path: &Path| {
        let member = members
            .iter()
            .find(|m| path.parent() == Some(m.id.as_ref()));
        let member = member.and_then(|m| Some((m, m.state.as_ref()?)));
        let text = member.and_then(|(member, state)| {
            let (key, new_key) = state.keys();
            match path.file_name()?.to_str()? {
                state::BUNDLE => Some(Zeroizing::new(state::encode_bundle(&state.bundle))),
                state::KEY => key,
                state::NEW_KEY => new_key,
                state::DECISIONS => member.routes.clone().map(Zeroizing::new),
                _ => None,
            }
        });
        text.ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, path.display().to_string()))
    };
    config.read_files(read).map_err(|e| e.to_string())?;
    Ok(config)
}

/// The decisions of a device that just enrolled as a machine (`routes`, as
/// for `config`): only with these does it take the server's firewall rules.
pub fn machine_decisions() -> String {
    state::Decisions::machine().text()
}

/// What the network of `config` offers, and what became of it with the
/// user's decisions, for the app.
#[derive(serde::Serialize)]
pub struct Offers<'a> {
    routes: &'a [crate::controlplane::status::OfferedRoute],
    zones: &'a [crate::controlplane::status::OfferedZone],
    segments: &'a [crate::controlplane::status::OfferedDestination],
}

pub fn offers(config: &Config) -> Offers<'_> {
    Offers {
        routes: &config.offered_routes,
        zones: &config.offered_zones,
        segments: &config.offered_segments,
    }
}

/// What the enrolled network of a member offers, or why the node isn't in it.
#[derive(serde::Serialize)]
pub struct Overview<'a> {
    /// The member's.
    id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    left_out: Option<&'a str>,
    #[serde(flatten)]
    offers: Offers<'a>,
}

/// For each enrolled network of `config` (see `combined`): how it is with the
/// others, for the app.
pub fn overview(config: &Config) -> Vec<Overview<'_>> {
    let used = config.all_networks().filter_map(|network| {
        Some(Overview {
            id: network.enrolled.as_ref()?.dir.display().to_string(),
            left_out: None,
            offers: offers(network),
        })
    });
    let aside = config.aside.iter().map(|aside| Overview {
        id: aside.enrolled.dir.display().to_string(),
        left_out: Some(&aside.reason),
        offers: Offers {
            routes: &[],
            zones: &[],
            segments: &[],
        },
    });
    used.chain(aside).collect()
}

/// The decisions `routes` (as for `config`), with the DNS zone `zone` taken
/// from the other network that has it (see `OfferedZone::taken_by`). The
/// others' decisions then need `yield_zone`.
pub fn take_zone(routes: Option<&str>, zone: &str) -> Result<String, String> {
    let mut decisions = routes.map_or(Ok(Default::default()), state::Decisions::parse)?;
    decisions.prefer_zone(zone.parse()?);
    Ok(decisions.text())
}

/// The decisions `routes` of a network that another one takes `zone` from.
pub fn yield_zone(routes: &str, zone: &str) -> Result<String, String> {
    let mut decisions = state::Decisions::parse(routes)?;
    decisions.yield_zone(&zone.parse()?);
    Ok(decisions.text())
}

/// The decisions on what the network offers (`routes`, as for `config`),
/// with `names` accepted (or rejected) from now on: routes' prefixes, DNS
/// zones, and what segments carry, as `<segment>=<destination>`. Prefixes
/// have a slash, zones never do.
pub fn decide(routes: Option<&str>, names: &[String], accept: bool) -> Result<String, String> {
    let mut decisions = match routes {
        Some(text) => state::Decisions::parse(text)?,
        None => state::Decisions::default(),
    };
    for name in names {
        if name.contains('=') {
            decisions.decide_carried(name.parse()?, accept);
        } else if name.contains('/') {
            let prefix: crate::util::prefix::Prefix =
                name.parse().map_err(|e| format!("{name}: {e}"))?;
            decisions.decide_route(prefix.network(), accept);
        } else {
            decisions.decide_zone(name.parse()?, accept);
        }
    }
    Ok(decisions.text())
}

/// What the enrollment thread tells the app, about the member with this ID.
// few of them, and short-lived
#[allow(clippy::large_enum_variant)]
pub enum Event {
    /// Store this state (replacing the old one), then answer: the thread
    /// waits for it.
    Store(String, State, Stored),
    /// A notice for the user.
    Notice(String, Notice),
    /// The user has to sign in again.
    Reauth(String),
}

/// The app's answer to `Event::Store`: whether it stored the state.
pub struct Stored(Sender<io::Result<()>>);

impl Stored {
    pub fn answer(self, result: io::Result<()>) {
        let _ = self.0.send(result);
    }
}

/// The enrollment thread of enrolled profiles, with or without a node:
/// polls and renews (see `agent`), until stopped or the device was removed
/// from all their networks.
pub struct Enrollment {
    commands: Sender<Command>,
    events: Receiver<Event>,
}

/// After a new state was stored, of the member with this ID: what the node
/// (if any) does with it.
pub type Apply = Box<dyn FnMut(&str, &State) -> io::Result<()> + Send>;

struct EventStore {
    /// By the members' IDs.
    states: BTreeMap<String, State>,
    events: Sender<Event>,
    apply: Apply,
}

impl EventStore {
    /// Have the app store the state of the member `dir`, changed by `change`.
    fn store(&mut self, dir: &Path, change: impl FnOnce(&State) -> State) -> io::Result<()> {
        let id = dir.display().to_string();
        let current = self.states.get_mut(&id);
        let current = current.ok_or_else(|| io::Error::other("no such profile"))?;
        let state = change(current);
        let (answer, stored) = bounded(1);
        self.events
            .send(Event::Store(id, state.clone(), Stored(answer)))
            .map_err(|_| io::Error::other("the app doesn't take the state"))?;
        stored
            .recv()
            .map_err(|_| io::Error::other("the app didn't store the state"))??;
        *current = state;
        Ok(())
    }
}

impl Store for EventStore {
    fn new_key(&mut self, dir: &Path, key: &SigningKey) -> io::Result<()> {
        self.store(dir, |state| state.with_new_key(key))
    }

    fn bundle(&mut self, dir: &Path, bundle: &SignedBundle) -> io::Result<()> {
        self.store(dir, |state| state.with_bundle(bundle))?;
        let id = dir.display().to_string();
        (self.apply)(&id, &self.states[&id])
    }

    fn notice(&mut self, dir: &Path, notice: &Notice) {
        let event = Event::Notice(dir.display().to_string(), notice.clone());
        let _ = self.events.send(event);
    }

    fn reauth(&mut self, dir: &Path) {
        let _ = self.events.send(Event::Reauth(dir.display().to_string()));
    }
}

impl Enrollment {
    /// Start the thread for the enrolled ones of `members`, whose
    /// configuration is `config` (see `combined`). `apply` gets every new
    /// state once the app stored it.
    pub fn start(config: &Config, members: &[Member], apply: Apply) -> io::Result<Enrollment> {
        let agents = agent::agents_by_dir(config)?;
        if agents.is_empty() {
            return Err(io::Error::other("not an enrolled profile"));
        }
        let https = Https::system()?;
        let (commands, received) = bounded(4);
        // a few notices may wait while the app stores a state
        let (sender, events) = bounded(32);
        let states = members
            .iter()
            .filter_map(|m| Some((m.id.clone(), m.state.clone()?)));
        let store = EventStore {
            states: states.collect(),
            events: sender,
            apply,
        };
        std::thread::Builder::new()
            .name("enroll".into())
            .spawn(move || {
                if let Err(e) = agent::run(agents, https, store, &received, false) {
                    log::error!(error:% = e; "enrollment failed");
                }
            })?;
        Ok(Enrollment { commands, events })
    }

    /// The next event; None once the thread has ended.
    pub fn event(&self) -> Option<Event> {
        self.events.recv().ok()
    }

    /// Stop the thread (it ends after its current request).
    pub fn stop(&self) {
        let _ = self.commands.try_send(Command::Stop);
    }

    /// Start signing in again, to the network of the member `id`: where the
    /// user signs in.
    pub fn reauth(&self, id: &str) -> Result<String, String> {
        agent::start_reauth(Some(&self.commands), Some(id.into()))
    }

    /// Ask the member `id`'s server for a new bundle now (see `agent::Refreshed`): a new
    /// one comes as an `Event::Store`, as at any poll. Blocks until the
    /// server answered.
    pub fn refresh(&self, id: &str) -> Result<Refreshed, String> {
        agent::refresh(Some(&self.commands), Some(id.into()))
    }

    /// Finish signing in again with the code; the error says whether
    /// another code may be tried.
    pub fn reauth_code(&self, id: &str, code: &str) -> Result<(), CollectError> {
        agent::finish_reauth(Some(&self.commands), Some(id.into()), code.to_owned())
            .map_err(|(message, again)| CollectError { message, again })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        controlplane::cert::{Certificate, Tbs, TrustAnchor},
        enroll::message::{Bundle, Network},
    };

    fn bundle(ca: &SigningKey, key: &SigningKey, removed: bool) -> SignedBundle {
        bundle_in(None, ca, key, removed)
    }

    /// In the network `net`::/64, with a CA for only that, a route and a zone;
    /// none: in fd00::/64, with a CA for any.
    fn bundle_in(
        net: Option<&str>,
        ca: &SigningKey,
        key: &SigningKey,
        removed: bool,
    ) -> SignedBundle {
        let scope = net.map(|net| vec![format!("{net}::/64").parse().unwrap()]);
        let net = net.unwrap_or("fd00");
        let address = |host: u8| format!("{net}::{host}").parse().unwrap();
        let zone = |zone: &str| crate::node::resolver::zones::Forward {
            zones: vec![zone.into()],
            servers: vec![format!("{net}::53").parse().unwrap()],
            fallback: true,
        };
        let zones = match scope {
            Some(_) => vec![zone("internal")],
            None => Vec::new(),
        };
        let anchor = TrustAnchor {
            public_key: ca.public_key().clone(),
            name: None,
            not_after: None,
            networks: scope,
        };
        let certificate = Certificate::issue(
            Tbs {
                name: "phone".into(),
                addresses: vec![format!("{net}::5/64").parse().unwrap()],
                groups: vec!["staff".into()],
                segments: vec![],
                hostnames: vec![],
                issued_at: 0,
                not_after: u64::MAX / 2,
                public_key: key.public_key().clone(),
            },
            ca,
        );
        SignedBundle::issue(
            Bundle {
                server: "https://enroll.example.com".into(),
                device: vec![1; 16],
                serial: 1,
                issued_at: 0,
                expires: u64::MAX / 2,
                network: (!removed).then(|| Network {
                    certificate,
                    cas: vec![anchor],
                    blocked: vec![],
                    lighthouses: vec![address(1)],
                    relays: vec![],
                    hosts: vec![(address(1), vec!["192.0.2.1:4242".into()])],
                    dns_forward: zones,
                    routes: vec![crate::enroll::message::Route {
                        prefix: "192.168.1.0/24".parse().unwrap(),
                        via: address(1),
                        backups: Vec::new(),
                    }],
                    segments: Vec::new(),
                    poll_interval: 3600,
                    machine: None,
                    renew_after: u64::MAX / 4,
                }),
                notices: vec![],
            },
            ca,
        )
        .unwrap()
    }

    #[test]
    fn routes_follow_the_decisions() {
        use crate::controlplane::status::RouteState;
        let ca = SigningKey::generate();
        let key = SigningKey::generate();
        let state = State::new(
            &bundle(&ca, &key, false),
            Some(&encode_key(LABEL_PRIVATE_KEY, &key)),
            None,
        );
        let routed = |routes: Option<&str>| {
            let config = config(&default_profile(), &state, routes).unwrap();
            let used: Vec<String> = config.routes.iter().map(|r| r.prefix.to_string()).collect();
            (used, config.offered_routes[0].state)
        };
        assert_eq!(routed(None), (vec![], RouteState::Undecided));
        let accepted = decide(None, &["192.168.1.0/24".into()], true).unwrap();
        assert_eq!(
            routed(Some(&accepted)),
            (vec!["192.168.1.0/24".into()], RouteState::Accepted)
        );
        // host bits are the network's
        let rejected = decide(Some(&accepted), &["192.168.1.7/24".into()], false).unwrap();
        assert_eq!(routed(Some(&rejected)), (vec![], RouteState::Rejected));
        let all: Vec<String> = ["10.0.0.0/8", "internal", "tv=224.0.0.1"]
            .map(String::from)
            .into();
        let decided = state::Decisions::parse(&decide(None, &all, true).unwrap()).unwrap();
        assert_eq!(
            (
                decided.accepted_routes.len(),
                decided.accepted_zones.len(),
                decided.accepted_segments.len()
            ),
            (1, 1, 1)
        );
        assert!(decide(None, &["no name".into()], true).is_err());
    }

    #[test]
    fn states_follow_renewals() {
        let ca = SigningKey::generate();
        let key = SigningKey::generate();
        let first = State::new(
            &bundle(&ca, &key, false),
            Some(&encode_key(LABEL_PRIVATE_KEY, &key)),
            None,
        );
        let parsed = State::parse(first.text()).unwrap();
        assert_eq!(parsed.text(), first.text());
        assert_eq!(parsed.summary().name, "phone");
        assert!(parsed.summary().valid);

        // a renewal: the new key, then the bundle for it
        let new_key = SigningKey::generate();
        let renewing = parsed.with_new_key(&new_key);
        let (old, pending) = State::parse(renewing.text()).unwrap().keys();
        assert_eq!(
            decode_key(LABEL_PRIVATE_KEY, &old.unwrap())
                .unwrap()
                .public_key(),
            key.public_key()
        );
        assert!(pending.is_some());
        // a bundle for the old key keeps both
        let same = renewing.with_bundle(&bundle(&ca, &key, false));
        assert!(same.keys().1.is_some());
        let renewed = renewing.with_bundle(&bundle(&ca, &new_key, false));
        let (current, pending) = State::parse(renewed.text()).unwrap().keys();
        assert_eq!(
            decode_key(LABEL_PRIVATE_KEY, &current.unwrap())
                .unwrap()
                .public_key(),
            new_key.public_key()
        );
        assert!(pending.is_none());

        // the configuration takes the certificate and network from it
        let config = config(&default_profile(), &renewed, None).unwrap();
        assert_eq!(
            config.lighthouses,
            ["fd00::1".parse::<std::net::Ipv6Addr>().unwrap()]
        );
        assert!(crate::node::instance::inspect(&config).is_ok());
        // who only shows the network gets the same from the bundle and the
        // decisions, and reads no key
        let mut shown = Config::parse(&default_profile()).unwrap();
        let text = Zeroizing::new(state::encode_bundle(&renewed.bundle));
        shown
            .read_without_secrets(|path| match path.file_name().and_then(|n| n.to_str()) {
                Some(state::BUNDLE) => Ok(text.clone()),
                Some(state::DECISIONS) => Err(io::ErrorKind::NotFound.into()),
                _ => panic!("read {}", path.display()),
            })
            .unwrap();
        assert_eq!(shown.lighthouses, config.lighthouses);
        assert_eq!(shown.offered_routes, config.offered_routes);
        assert!(shown.enrolled.is_none());

        // a removal drops the keys
        let removed = renewed.with_bundle(&bundle(&ca, &new_key, true));
        let parsed = State::parse(removed.text()).unwrap();
        assert!(parsed.summary().removed);
        assert_eq!(parsed.keys(), (None, None));
        assert!(config_err(&removed).contains("removed"));
    }

    /// A new member of the network `net` (see `bundle_in`).
    fn member(id: &str, net: Option<&str>, routes: Option<String>) -> Member {
        let (ca, key) = (SigningKey::generate(), SigningKey::generate());
        let bundle = bundle_in(net, &ca, &key, false);
        Member {
            id: id.into(),
            name: "home".into(),
            profile: default_profile(),
            state: Some(State::new(
                &bundle,
                Some(&encode_key(LABEL_PRIVATE_KEY, &key)),
                None,
            )),
            routes,
        }
    }

    /// Several profiles are one node, with the zones and routes of all.
    #[test]
    fn several_profiles() {
        use crate::controlplane::status::RouteState::{Accepted, LeftOut};
        let all = ["192.168.1.0/24".to_string(), "internal".into()];
        let decided = decide(None, &all, true).unwrap();
        let mut members = [
            member("a", Some("fd0a"), Some(decided.clone())),
            member("b", Some("fd0b"), Some(decided.clone())),
        ];
        members[1].profile = format!("mtu = 1300\n{}", default_profile());
        let both = combined(&members).unwrap();
        // the same name twice: still two
        let names: Vec<_> = both.all_networks().map(|n| n.name.clone()).collect();
        assert_eq!(names, [Some("home".into()), Some("home (2)".into())]);
        let interface = crate::node::instance::inspect(&both).unwrap();
        let addresses: Vec<_> = interface.addresses.iter().map(|a| a.to_string()).collect();
        assert_eq!(addresses, ["fd0a::5/64", "fd0b::5/64"]);
        assert_eq!((interface.mtu, both.routes.len()), (1300, 1));
        assert!(!interface.dns.is_empty());
        let zones = |members: &[Member]| {
            let config = combined(members).unwrap();
            let overview = overview(&config);
            let ids: Vec<_> = overview.iter().map(|o| o.id.as_str()).collect();
            assert_eq!(ids, ["a", "b"]);
            [0, 1].map(|i| overview[i].offers.zones[0].clone())
        };
        let [first, second] = zones(&members);
        assert_eq!((first.state, second.state), (Accepted, LeftOut));
        assert_eq!(second.taken_by.as_deref(), Some("home"));
        // taken by the second one, and back
        members[1].routes = Some(take_zone(Some(&decided), "internal").unwrap());
        let [first, second] = zones(&members);
        assert_eq!((first.state, second.state), (LeftOut, Accepted));
        members[0].routes = Some(take_zone(Some(&decided), "internal").unwrap());
        let second = members[1].routes.clone().unwrap();
        members[1].routes = Some(yield_zone(&second, "internal").unwrap());
        let [first, second] = zones(&members);
        assert_eq!((first.state, second.state), (Accepted, LeftOut));

        // one by hand, with settings for the whole node
        let hand = |state| Member {
            state,
            profile: "enrollment = \"elsewhere\"".into(),
            ..members[0].clone()
        };
        assert!(combined(&[hand(None)]).is_err());
        assert!(combined(&[hand(members[0].state.clone())]).is_err());
        // an ID twice, or none
        assert!(combined(&[members[0].clone(), members[0].clone()]).is_err());
        assert!(combined(&[]).is_err());
    }

    /// One the node can't be in with the others is left out, and says why.
    #[test]
    fn profiles_left_out() {
        use crate::node::files;
        let left_out = |members: &[Member]| {
            let config = combined(members).unwrap();
            assert!(crate::node::instance::inspect(&config).is_ok());
            let overview = overview(&config);
            let out = overview
                .iter()
                .filter_map(|o| Some((o.id.clone(), o.left_out?)));
            let out: Vec<_> = out.map(|(id, why)| (id, why.to_string())).collect();
            assert_eq!(out.len(), 1, "{out:?}");
            out.into_iter().next().unwrap()
        };
        let home = member("home", Some("fd0a"), None);
        // the same addresses
        let (id, why) = left_out(&[home.clone(), member("too", Some("fd0a"), None)]);
        assert!(id == "too" && why.contains("in common"), "{why}");
        // CAs from before there were networks in them
        let (id, why) = left_out(&[member("old", None, None), member("older", None, None)]);
        assert!(id == "older" && why.contains("any address"), "{why}");
        // removed
        let mut gone = member("gone", Some("fd0b"), None);
        let (ca, key) = (SigningKey::generate(), SigningKey::generate());
        let removed = bundle_in(Some("fd0b"), &ca, &key, true);
        gone.state = Some(gone.state.unwrap().with_bundle(&removed));
        let (id, why) = left_out(&[gone.clone(), home]);
        assert!(id == "gone" && why.contains("removed"), "{why}");
        assert!(combined(std::slice::from_ref(&gone)).is_err());
        // next to one by hand: no server to ask, but a network
        let (ca, key) = (SigningKey::generate(), SigningKey::generate());
        let hand = bundle_in(Some("fd0a"), &ca, &key, false);
        let network = hand.bundle().network.as_ref().unwrap();
        let profile = format!(
            "certificate = \"\"\"\n{}\"\"\"\nkey = \"\"\"\n{}\"\"\"\nca = [\"\"\"\n{}\"\"\"]\n",
            *files::encode_pem(files::LABEL_CERTIFICATE, network.certificate.as_bytes()),
            *encode_key(LABEL_PRIVATE_KEY, &key),
            files::encode_ca(&network.cas[0]),
        );
        let hand = Member {
            profile,
            state: None,
            ..member("hand", None, None)
        };
        let config = combined(&[hand, gone]).unwrap();
        assert!(crate::node::instance::inspect(&config).is_ok());
        assert_eq!(config.enrollments().count(), 0);
    }

    /// Each state goes to its profile.
    #[test]
    fn stores_each_state() {
        let (a, b) = (
            member("a", Some("fd0a"), None),
            member("b", Some("fd0b"), None),
        );
        let states = [&a, &b].map(|m| (m.id.clone(), m.state.clone().unwrap()));
        let (events, received) = bounded(4);
        let (applied, apply) = bounded(4);
        let mut store = EventStore {
            states: states.into(),
            events,
            apply: Box::new(move |id, state| {
                applied
                    .send((id.to_owned(), state.text().to_owned()))
                    .unwrap();
                Ok(())
            }),
        };
        let app = std::thread::spawn(move || {
            let mut stored = Vec::new();
            while let Ok(event) = received.recv() {
                match event {
                    Event::Store(id, state, answer) => {
                        stored.push((id, state.text().to_owned()));
                        answer.answer(Ok(()));
                    }
                    Event::Reauth(id) => stored.push((id, "reauth".into())),
                    Event::Notice(..) => panic!(),
                }
            }
            stored
        });
        let new_key = SigningKey::generate();
        store.new_key(Path::new("b"), &new_key).unwrap();
        let (ca, key) = (SigningKey::generate(), SigningKey::generate());
        let bundle = bundle_in(Some("fd0a"), &ca, &key, false);
        store.bundle(Path::new("a"), &bundle).unwrap();
        store.reauth(Path::new("b"));
        assert!(store.new_key(Path::new("c"), &new_key).is_err());
        drop(store);
        let stored = app.join().unwrap();
        let with_key = b.state.unwrap().with_new_key(&new_key);
        assert_eq!(stored[0], ("b".into(), with_key.text().to_owned()));
        assert_eq!(stored[1], apply.recv().unwrap());
        assert_eq!(stored[1].0, "a");
        assert_eq!(stored[2], ("b".into(), "reauth".into()));
        assert!(apply.recv().is_err());
    }

    fn config_err(state: &State) -> String {
        config(&default_profile(), state, None).err().unwrap()
    }

    #[test]
    fn rejects_broken_states() {
        assert!(State::parse("").is_err());
        assert!(
            State::parse("-----BEGIN WEFT PRIVATE KEY-----\n-----END WEFT PRIVATE KEY-----\n")
                .is_err()
        );
        let ca = SigningKey::generate();
        let key = SigningKey::generate();
        let no_key = State::new(&bundle(&ca, &key, false), None, None);
        assert!(State::parse(no_key.text()).is_err());
    }
}
