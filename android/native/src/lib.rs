//! The JNI bridge: the native methods of the Kotlin object
//! `dev.nefario.weft.Weft`.
//!
//! Profiles come as `members: Array<String?>`, five items for each, one node
//! being in the networks of all of them: an ID, a name for messages, the
//! profile (a configuration with inline keys), and for an enrolled one its
//! state and the user's decisions on what its network offers (`routes`).
//!
//! - `inspect(members): Interface` checks profiles and says what the TUN
//!   device needs, for `VpnService.Builder`.
//! - `start(members, tunFd, dnsServers): Long` runs a node on the TUN device
//!   the builder established, and returns a handle. With a state, also the
//!   enrollment thread (see below).
//! - `networkChanged(handle, dnsServers)`: the underlying network changed
//!   (Wi-Fi, mobile data): tells the peers where we are now.
//! - `served(members): Array<String>`: the networks behind the phone it
//!   serves to others, as a gateway; `gatewayNetworks(handle, prefixes,
//!   networks)`: the local networks the phone is in, for its connections
//!   there (`Network.getNetworkHandle()`).
//! - `stop(handle)` stops it (telling the peers); `await(handle): String?`
//!   waits for the end, and says why if it wasn't `stop`.
//!
//! Enrollment (see `weft::enrollment`): the app keeps the state, a text,
//! encrypted like profiles.
//! - `readInvite(invite): InviteInfo`, then `enroll(invite, name, machine):
//!   Progress` and, while it's pending, `collect(handle, code)`;
//!   `cancel(handle)` forgets one. `Progress.state` is the new state.
//! - `summary(state): Summary`, `defaultProfile(): String`.
//! - `offers(members): String`: the routes and DNS zones the networks offer,
//!   and what became of them, or why one is left out (JSON, as in `weft
//!   status`); `decide(routes, names, accept): String` the new decisions;
//!   `takeZone(routes, zone): String` those with another network's zone, and
//!   `yieldZone(routes, zone): String` that one's.
//! - `inboundRules(profile): String`: a profile's own inbound firewall rules
//!   (JSON); `addInboundRule(profile, proto, port, groups): String` and
//!   `removeInboundRule(profile, index): String` the profile with one more,
//!   or without one.
//! - The enrollment thread of a running node (its handle), or of profiles
//!   alone (`startEnrollment(members)`, while the VPN is off): the
//!   app takes its events with `event(handle): Event?` (blocking, on a
//!   thread of its own, until null), stores each new state and then calls
//!   `stored(handle, error)`; `reauth(handle, id): String` and
//!   `reauthCode(handle, id, code): Progress` sign in again to that profile's
//!   network; `refresh(handle, id): String` asks the server for a new bundle now;
//!   `stopEnrollment(handle)`.
//!
//! Handles are numbers in registries, not pointers: using one twice, or
//! after it ended, does nothing. Errors become exceptions:
//! `IllegalArgumentException` for profiles, `IOException` for starting.
//! Logs go to logcat (tag "weft").

use std::{
    collections::HashMap,
    ffi::c_void,
    io,
    net::{IpAddr, SocketAddr},
    os::fd::{BorrowedFd, FromRawFd, OwnedFd},
    path::PathBuf,
    sync::{
        Arc, Mutex, Once, OnceLock,
        atomic::{AtomicI64, Ordering},
    },
};

use jni::{
    Env, EnvUnowned, JValue, jni_sig, jni_str,
    objects::{JByteArray, JClass, JLongArray, JObject, JObjectArray, JString},
    refs::Reference,
    strings::JNIString,
    sys::{jint, jlong},
};
use weft::{
    Config, Node, Prefix, Prepared, SystemInfo, Tun,
    enrollment::{
        self, CollectError, Enrolling, Enrollment, Event, Member, Progress, State, Stored,
    },
    inbound,
};

/// Running nodes, by handle.
static NODES: Mutex<Registry> = Mutex::new(Registry { nodes: None });

struct Registry {
    nodes: Option<HashMap<jlong, Running>>,
}

/// The next handle, for nodes, enrollments and enrollment threads alike.
fn next_handle() -> jlong {
    static NEXT: AtomicI64 = AtomicI64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

#[derive(Clone)]
struct Running {
    node: Arc<Node>,
    /// Whether the node asks Android's DNS servers (the profile has none
    /// of its own): then it follows them to other networks.
    android_dns: bool,
}

fn running(handle: jlong) -> Option<Running> {
    let registry = NODES.lock().unwrap();
    registry.nodes.as_ref()?.get(&handle).cloned()
}

fn node(handle: jlong) -> Option<Arc<Node>> {
    running(handle).map(|r| r.node)
}

/// What a native method failed with, as the exception Kotlin sees.
enum Failure {
    Profile(String),
    Io(io::Error),
}

impl Failure {
    fn throw(self, env: &mut Env) {
        let (class, message) = match self {
            Failure::Profile(m) => (jni_str!("java/lang/IllegalArgumentException"), m),
            Failure::Io(e) => (jni_str!("java/io/IOException"), e.to_string()),
        };
        let _ = env.throw_new(class, JNIString::from(message));
    }
}

fn string(env: &Env, text: &JString) -> Result<String, Failure> {
    text.try_to_string(env)
        .map_err(|e| Failure::Profile(e.to_string()))
}

fn optional(env: &Env, text: &JString) -> Result<Option<String>, Failure> {
    if text.is_null() {
        return Ok(None);
    }
    string(env, text).map(Some)
}

/// The profiles in `members` (see the top).
fn members(env: &mut Env, members: &JObjectArray<JString>) -> Result<Vec<Member>, Failure> {
    let mut items = Vec::new();
    for i in 0..members.len(env).map_err(jni)? {
        let item = members.get_element(env, i).map_err(jni)?;
        items.push(optional(env, &item)?);
    }
    let missing = || Failure::Profile("incomplete profiles".into());
    let member = |items: &[Option<String>]| {
        let [Some(id), Some(name), Some(profile), state, routes] = items else {
            return Err(missing());
        };
        let state = state.as_deref().map(State::parse).transpose();
        Ok(Member {
            id: id.clone(),
            name: name.clone(),
            profile: profile.clone(),
            state: state.map_err(|e| Failure::Profile(e.to_string()))?,
            routes: routes.clone(),
        })
    };
    items.chunks(5).map(member).collect()
}

fn combined(members: &[Member]) -> Result<Config, Failure> {
    enrollment::combined(members).map_err(Failure::Profile)
}

/// `inspect(members: Array<String?>): Interface`
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_nefario_weft_Weft_inspect<'caller>(
    mut unowned: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    profiles: JObjectArray<'caller, JString<'caller>>,
) -> JObject<'caller> {
    init_logging();
    unowned
        .with_env(|env| -> jni::errors::Result<JObject<'caller>> {
            let interface = members(env, &profiles).and_then(|members| {
                let config = combined(&members)?;
                weft::inspect(&config).map_err(|e| Failure::Profile(e.to_string()))
            });
            let interface = match interface {
                Ok(interface) => interface,
                Err(failure) => {
                    failure.throw(env);
                    return Ok(JObject::null());
                }
            };
            let name = env.new_string(&interface.name)?;
            let addresses = strings(env, interface.addresses.iter().map(ToString::to_string))?;
            let routes = strings(env, interface.routes.iter().map(ToString::to_string))?;
            let dns = strings(env, interface.dns.iter().map(ToString::to_string))?;
            env.new_object(
                jni_str!("dev/nefario/weft/Interface"),
                jni_sig!(
                    (java.lang.String, java.lang.String[], java.lang.String[], jint, java.lang.String[])
                        -> void
                ),
                &[
                    JValue::Object(&name),
                    JValue::Object(&addresses),
                    JValue::Object(&routes),
                    JValue::Int(jint::from(interface.mtu)),
                    JValue::Object(&dns),
                ],
            )
        })
        .resolve::<jni::errors::ThrowRuntimeExAndDefault>()
}

/// `served(members: Array<String?>): Array<String>`: the networks behind the
/// phone that a node with these profiles serves, through Weft's proxy.
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_nefario_weft_Weft_served<'caller>(
    mut unowned: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    profiles: JObjectArray<'caller, JString<'caller>>,
) -> JObjectArray<'caller, JString<'caller>> {
    unowned
        .with_env(|env| -> jni::errors::Result<_> {
            let served = members(env, &profiles).and_then(|members| {
                let config = combined(&members)?;
                Ok(match config.uses_gateway_proxy() {
                    true => config.served().iter().map(|p| p.to_string()).collect(),
                    false => Vec::new(),
                })
            });
            match served {
                Ok(served) => strings(env, served.into_iter()),
                Err(failure) => {
                    failure.throw(env);
                    Ok(JObjectArray::<JString>::null())
                }
            }
        })
        .resolve::<jni::errors::ThrowRuntimeExAndDefault>()
}

/// A `String[]`.
fn strings<'local>(
    env: &mut Env<'local>,
    items: impl ExactSizeIterator<Item = String>,
) -> jni::errors::Result<JObjectArray<'local, JString<'local>>> {
    let array = JObjectArray::<JString>::new(env, items.len(), JString::null())?;
    for (i, item) in items.enumerate() {
        let item = env.new_string(item)?;
        array.set_element(env, i, &item)?;
    }
    Ok(array)
}

/// `start(members: Array<String?>, tunFd: Int, dnsServers: Array<String>):
/// Long`. Takes ownership of `tunFd` (from
/// `ParcelFileDescriptor.detachFd()`), also if it fails. `dnsServers` are
/// the underlying network's, used unless the profile sets `dns_servers`.
/// With enrolled profiles, the node's handle is also their enrollment thread's.
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_nefario_weft_Weft_start<'caller>(
    mut unowned: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    profiles: JObjectArray<'caller, JString<'caller>>,
    tun_fd: jint,
    dns_servers: JObjectArray<'caller, JString<'caller>>,
) -> jlong {
    init_logging();
    if tun_fd < 0 {
        return unowned
            .with_env(|env| -> jni::errors::Result<jlong> {
                Failure::Io(io::Error::other("no TUN device")).throw(env);
                Ok(0)
            })
            .resolve::<jni::errors::ThrowRuntimeExAndDefault>();
    }
    // SAFETY: Kotlin hands us the descriptor (detached from its
    // ParcelFileDescriptor), so nothing else owns or closes it
    let tun = unsafe { OwnedFd::from_raw_fd(tun_fd) };
    unowned
        .with_env(|env| -> jni::errors::Result<jlong> {
            let servers = strings_from(env, &dns_servers)?;
            match members(env, &profiles).and_then(|members| start(members, tun, &servers)) {
                Ok(handle) => Ok(handle),
                Err(failure) => {
                    failure.throw(env);
                    Ok(0)
                }
            }
        })
        .resolve::<jni::errors::ThrowRuntimeExAndDefault>()
}

/// The items of a `String[]`.
fn strings_from(env: &mut Env, array: &JObjectArray<JString>) -> jni::errors::Result<Vec<String>> {
    (0..array.len(env)?)
        .map(|i| array.get_element(env, i)?.try_to_string(env))
        .collect()
}

fn start(members: Vec<Member>, tun: OwnedFd, servers: &[String]) -> Result<jlong, Failure> {
    let mut config = combined(&members)?;
    let android_dns = config.dns_servers.is_empty();
    if android_dns {
        config.dns_servers = dns_servers(servers);
    }
    log::set_max_level(config.log_level);
    let interface = weft::inspect(&config).map_err(Failure::Io)?;
    // the enrollment thread's, before the node takes the configuration;
    // none if the servers removed all enrolled ones, next to one by hand
    let enrolled = config.enrollments().next().is_some();
    let enrolled = enrolled.then(|| combined(&members)).transpose()?;
    let node = SystemInfo::read(&config)
        .and_then(|system| Prepared::new(config, &system, Tun::Fd(tun)))
        .and_then(Prepared::start)
        .map_err(Failure::Io)?;
    let node = Arc::new(node);
    let handle = next_handle();
    if let Some(config) = enrolled {
        let apply = apply(
            node.clone(),
            members.clone(),
            interface,
            android_dns.then(|| servers.to_vec()),
        );
        match Enrollment::start(&config, &members, apply) {
            Ok(thread) => add_thread(handle, thread),
            Err(e) => {
                node.stop();
                let _ = node.wait();
                return Err(Failure::Io(e));
            }
        }
    }
    let mut registry = NODES.lock().unwrap();
    registry
        .nodes
        .get_or_insert_with(HashMap::new)
        .insert(handle, Running { node, android_dns });
    Ok(handle)
}

/// What a running node does with a new state from its enrollment thread:
/// reload, unless its TUN device needs other addresses, routes or MTU (the
/// app then sets the VPN up anew, seeing the same in `inspect`); stop
/// after a removal from every network. `members`: what it started with (the
/// app connects again after new decisions).
fn apply(
    node: Arc<Node>,
    mut members: Vec<Member>,
    interface: weft::Interface,
    servers: Option<Vec<String>>,
) -> enrollment::Apply {
    Box::new(move |id: &str, state: &State| {
        if let Some(member) = members.iter_mut().find(|m| m.id == id) {
            member.state = Some(state.clone());
        }
        let removed = |m: &Member| m.state.as_ref().is_some_and(|s| s.summary().removed);
        if members.iter().all(removed) {
            node.stop();
            return Ok(());
        }
        let mut config = enrollment::combined(&members).map_err(io::Error::other)?;
        if config.no_network {
            log::info!("in no network for now: the app waits for a new certificate");
            return Ok(());
        }
        if weft::inspect(&config)? != interface {
            log::info!("the new certificate needs a new TUN device: the app restarts the VPN");
            return Ok(());
        }
        if let Some(servers) = &servers {
            config.dns_servers = dns_servers(servers);
        }
        node.reload(config)
    })
}

/// Android's DNS servers (`InetAddress.hostAddress`), on port 53. A
/// link-local IPv6 address comes with its interface (`fe80::1%wlan0`),
/// which we can't use: it's skipped.
fn dns_servers(servers: &[String]) -> Vec<SocketAddr> {
    servers
        .iter()
        .filter_map(|s| s.parse::<IpAddr>().ok())
        .map(|ip| SocketAddr::new(ip, 53))
        .collect()
}

/// `networkChanged(handle: Long, dnsServers: Array<String>)`: the
/// underlying network changed; `dnsServers` are the new one's. Blocks only
/// briefly (until the node takes the news).
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_nefario_weft_Weft_networkChanged<'caller>(
    mut unowned: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    handle: jlong,
    servers: JObjectArray<'caller, JString<'caller>>,
) {
    let Some(running) = running(handle) else {
        return;
    };
    unowned
        .with_env(|env| -> jni::errors::Result<()> {
            let servers = if running.android_dns {
                dns_servers(&strings_from(env, &servers)?)
            } else {
                Vec::new()
            };
            // it may have stopped meanwhile: `await` says why
            let _ = running.node.network_changed(servers);
            Ok(())
        })
        .resolve::<jni::errors::ThrowRuntimeExAndDefault>()
}

/// `gatewayNetworks(handle: Long, prefixes: Array<String>, networks:
/// LongArray)`: the local networks the phone is in, each prefix with the
/// handle of its `Network`: the gateway proxy's connections there go
/// through that one, whichever is Android's default. Returns right away.
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_nefario_weft_Weft_gatewayNetworks<'caller>(
    mut unowned: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    handle: jlong,
    prefixes: JObjectArray<'caller, JString<'caller>>,
    networks: JLongArray<'caller>,
) {
    let Some(node) = node(handle) else {
        return;
    };
    unowned
        .with_env(|env| -> jni::errors::Result<()> {
            let prefixes = strings_from(env, &prefixes)?;
            let mut handles = vec![0; networks.len(env)?];
            networks.get_region(env, 0, &mut handles)?;
            node.gateway_networks(local_networks(&prefixes, &handles), bind_socket);
            Ok(())
        })
        .resolve::<jni::errors::ThrowRuntimeExAndDefault>()
}

/// Each prefix with its network's handle; what isn't one is skipped.
fn local_networks(prefixes: &[String], handles: &[jlong]) -> Vec<(Prefix, u64)> {
    prefixes
        .iter()
        .zip(handles)
        // handles are unsigned (`net_handle_t`), which Java doesn't have
        .filter_map(|(prefix, &handle)| Some((prefix.parse().ok()?, handle as u64)))
        .collect()
}

/// Have a socket's packets go through one of Android's networks.
#[cfg(target_os = "android")]
fn bind_socket(socket: BorrowedFd<'_>, network: u64) -> io::Result<()> {
    use std::{ffi::c_int, os::fd::AsRawFd};
    // android/multinetwork.h
    #[link(name = "android")]
    unsafe extern "C" {
        fn android_setsocknetwork(network: u64, fd: c_int) -> c_int;
    }
    // SAFETY: the descriptor is open while it's borrowed; the network is
    // only a number, which the system checks
    match unsafe { android_setsocknetwork(network, socket.as_raw_fd()) } {
        0 => Ok(()),
        _ => Err(io::Error::last_os_error()),
    }
}

/// Elsewhere (testing on Linux), there's nothing to choose.
#[cfg(not(target_os = "android"))]
fn bind_socket(_socket: BorrowedFd<'_>, _network: u64) -> io::Result<()> {
    Ok(())
}

/// `dnsQuery(handle: Long): DnsQuery?`: with `[dns] resolver`, the next
/// query for the underlying network's resolvers (Kotlin asks them with
/// `DnsResolver.rawQuery`, and hands the answer to `dnsAnswer`). Blocks
/// until there is one (call it from a thread of its own); `null` once the
/// node has stopped, or without a resolver.
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_nefario_weft_Weft_dnsQuery<'caller>(
    mut unowned: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    handle: jlong,
) -> JObject<'caller> {
    let ask = node(handle)
        .and_then(|node| node.upstream())
        .and_then(|upstream| upstream.next());
    unowned
        .with_env(|env| -> jni::errors::Result<JObject<'caller>> {
            let Some(ask) = ask else {
                return Ok(JObject::null());
            };
            let msg = env.byte_array_from_slice(&ask.msg)?;
            env.new_object(
                jni_str!("dev/nefario/weft/DnsQuery"),
                jni_sig!((jlong, jbyte[]) -> void),
                // IDs count up from 0: they stay far below i64::MAX
                &[JValue::Long(ask.id as jlong), JValue::Object(&msg)],
            )
        })
        .resolve::<jni::errors::ThrowRuntimeExAndDefault>()
}

/// `dnsStatus(handle: Long): String?`: with `[dns] resolver`, its zones
/// and its counters, as the JSON of `weft status --json`'s `dns`; `null` without a resolver, or once the node has
/// stopped. Blocks for a moment at most (call it off the main thread).
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_nefario_weft_Weft_dnsStatus<'caller>(
    mut unowned: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    handle: jlong,
) -> JString<'caller> {
    let json = node(handle)
        .and_then(|node| node.dns_status())
        .and_then(|status| serde_json::to_string(&status).ok());
    unowned
        .with_env(|env| -> jni::errors::Result<JString<'caller>> {
            match json {
                Some(json) => env.new_string(json),
                None => Ok(JString::null()),
            }
        })
        .resolve::<jni::errors::ThrowRuntimeExAndDefault>()
}

/// `dnsAnswer(handle: Long, id: Long, answer: ByteArray?)`: the answer to
/// the query `id` from `dnsQuery`, as `rawQuery` gave it, or `null` if it
/// failed. Doesn't block.
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_nefario_weft_Weft_dnsAnswer<'caller>(
    mut unowned: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    handle: jlong,
    id: jlong,
    answer: JByteArray<'caller>,
) {
    let Some(upstream) = node(handle).and_then(|node| node.upstream()) else {
        return;
    };
    unowned
        .with_env(|env| -> jni::errors::Result<()> {
            let answer = match answer.is_null() {
                true => None,
                false => Some(env.convert_byte_array(&answer)?),
            };
            upstream.answer(id as u64, answer);
            Ok(())
        })
        .resolve::<jni::errors::ThrowRuntimeExAndDefault>()
}

/// `stop(handle: Long)`
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_nefario_weft_Weft_stop<'caller>(
    _unowned: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    handle: jlong,
) {
    if let Some(node) = node(handle) {
        node.stop();
    }
}

/// `await(handle: Long): String?`: blocks until the node has stopped (call
/// it from a thread of its own), then releases the handle. `null` after
/// `stop`, otherwise the error that stopped the node.
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_nefario_weft_Weft_await<'caller>(
    mut unowned: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    handle: jlong,
) -> JString<'caller> {
    let result = match node(handle) {
        Some(node) => node.wait(),
        None => Ok(()),
    };
    if let Some(thread) = thread(handle) {
        thread.stop();
    }
    // the node has stopped: dropping it frees what's left
    if let Some(nodes) = NODES.lock().unwrap().nodes.as_mut() {
        nodes.remove(&handle);
    }
    unowned
        .with_env(|env| -> jni::errors::Result<JString<'caller>> {
            match result {
                Ok(()) => Ok(JString::null()),
                Err(e) => env.new_string(e.to_string()),
            }
        })
        .resolve::<jni::errors::ThrowRuntimeExAndDefault>()
}

/// Enrollments waiting for the user, by handle.
static ENROLLING: Mutex<Option<HashMap<jlong, Enrolling>>> = Mutex::new(None);

/// Enrollment threads, by handle (a node's, or their own), with the
/// answer to the state the app is storing.
static THREADS: Mutex<Option<HashMap<jlong, Thread>>> = Mutex::new(None);

struct Thread {
    enrollment: Arc<Enrollment>,
    storing: Option<Stored>,
}

fn add_thread(handle: jlong, enrollment: Enrollment) {
    THREADS
        .lock()
        .unwrap()
        .get_or_insert_with(HashMap::new)
        .insert(
            handle,
            Thread {
                enrollment: Arc::new(enrollment),
                storing: None,
            },
        );
}

fn thread(handle: jlong) -> Option<Arc<Enrollment>> {
    let threads = THREADS.lock().unwrap();
    threads.as_ref()?.get(&handle).map(|t| t.enrollment.clone())
}

/// Run `f` with an environment, throwing what it fails with.
fn throwing<'caller, T: Default>(
    unowned: &mut EnvUnowned<'caller>,
    f: impl FnOnce(&mut Env<'caller>) -> Result<T, Failure>,
) -> T {
    unowned
        .with_env(|env| -> jni::errors::Result<T> {
            match f(env) {
                Ok(value) => Ok(value),
                Err(failure) => {
                    failure.throw(env);
                    Ok(T::default())
                }
            }
        })
        .resolve::<jni::errors::ThrowRuntimeExAndDefault>()
}

/// A JNI error as a failure (the exception it may have raised stays).
fn jni(e: jni::errors::Error) -> Failure {
    Failure::Io(io::Error::other(e.to_string()))
}

fn new_string<'local>(
    env: &mut Env<'local>,
    text: Option<&str>,
) -> Result<JString<'local>, Failure> {
    match text {
        Some(text) => env.new_string(text).map_err(jni),
        None => Ok(JString::null()),
    }
}

/// `readInvite(invite: String): InviteInfo`
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_nefario_weft_Weft_readInvite<'caller>(
    mut unowned: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    invite: JString<'caller>,
) -> JObject<'caller> {
    init_logging();
    throwing(&mut unowned, |env| {
        let info = enrollment::read_invite(&string(env, &invite)?).map_err(Failure::Profile)?;
        let server = new_string(env, Some(&info.server))?;
        let ca = new_string(env, info.ca.as_deref())?;
        env.new_object(
            jni_str!("dev/nefario/weft/InviteInfo"),
            jni_sig!((java.lang.String, java.lang.String, jboolean, jboolean) -> void),
            &[
                JValue::Object(&server),
                JValue::Object(&ca),
                JValue::Bool(info.code),
                JValue::Bool(info.machine),
            ],
        )
        .map_err(jni)
    })
}

/// A `Progress(handle, url, state, error, again)`.
fn progress<'local>(
    env: &mut Env<'local>,
    handle: jlong,
    url: Option<&str>,
    state: Option<&str>,
    error: Option<&CollectError>,
) -> Result<JObject<'local>, Failure> {
    let url = new_string(env, url)?;
    let state = new_string(env, state)?;
    let message = new_string(env, error.map(|e| e.message.as_str()))?;
    env.new_object(
        jni_str!("dev/nefario/weft/Progress"),
        jni_sig!((jlong, java.lang.String, java.lang.String, java.lang.String, jboolean) -> void),
        &[
            JValue::Long(handle),
            JValue::Object(&url),
            JValue::Object(&state),
            JValue::Object(&message),
            JValue::Bool(error.is_some_and(|e| e.again)),
        ],
    )
    .map_err(jni)
}

/// Where an enrollment is: done (forgotten), or kept under `handle`.
fn went_on<'local>(
    env: &mut Env<'local>,
    handle: jlong,
    enrolling: Enrolling,
    result: Result<Progress, CollectError>,
) -> Result<JObject<'local>, Failure> {
    let keep = |enrolling| {
        ENROLLING
            .lock()
            .unwrap()
            .get_or_insert_with(HashMap::new)
            .insert(handle, enrolling);
    };
    match result {
        Ok(Progress::Done(state)) => progress(env, 0, None, Some(state.text()), None),
        Ok(Progress::SignIn(url)) => {
            keep(enrolling);
            progress(env, handle, Some(&url), None, None)
        }
        Ok(Progress::Waiting) => {
            keep(enrolling);
            progress(env, handle, None, None, None)
        }
        Err(error) => {
            if error.again {
                keep(enrolling);
            }
            progress(env, handle, None, None, Some(&error))
        }
    }
}

/// `enroll(invite: String, name: String, machine: Boolean): Progress`:
/// blocks (network). `machine`: the user agreed to that.
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_nefario_weft_Weft_enroll<'caller>(
    mut unowned: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    invite: JString<'caller>,
    name: JString<'caller>,
    machine: jni::sys::jboolean,
) -> JObject<'caller> {
    init_logging();
    throwing(&mut unowned, |env| {
        let invite = string(env, &invite)?;
        let name = string(env, &name)?;
        let (enrolling, progress) = enrollment::enroll(&invite, &name, "android", machine)
            .map_err(|e| Failure::Io(io::Error::other(e)))?;
        went_on(env, next_handle(), enrolling, Ok(progress))
    })
}

/// `collect(handle: Long, code: String?): Progress`: blocks (network).
/// Without a code: whether it was approved meanwhile.
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_nefario_weft_Weft_collect<'caller>(
    mut unowned: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    handle: jlong,
    code: JString<'caller>,
) -> JObject<'caller> {
    throwing(&mut unowned, |env| {
        let code = optional(env, &code)?;
        // out of the registry while it's asking the server
        let taken = ENROLLING
            .lock()
            .unwrap()
            .as_mut()
            .and_then(|e| e.remove(&handle));
        let Some(mut enrolling) = taken else {
            return Err(Failure::Io(io::Error::other("no such enrollment")));
        };
        let result = enrolling.collect(code.as_deref());
        went_on(env, handle, enrolling, result)
    })
}

/// `cancel(handle: Long)`: forget an enrollment.
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_nefario_weft_Weft_cancel<'caller>(
    _unowned: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    handle: jlong,
) {
    if let Some(enrolling) = ENROLLING.lock().unwrap().as_mut() {
        enrolling.remove(&handle);
    }
}

/// `summary(state: String): Summary`
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_nefario_weft_Weft_summary<'caller>(
    mut unowned: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    state: JString<'caller>,
) -> JObject<'caller> {
    init_logging();
    throwing(&mut unowned, |env| {
        let state =
            State::parse(&string(env, &state)?).map_err(|e| Failure::Profile(e.to_string()))?;
        let summary = state.summary();
        let server = new_string(env, Some(&summary.server))?;
        let network = new_string(env, Some(&summary.network))?;
        let name = new_string(env, Some(&summary.name))?;
        let addresses = strings(env, summary.addresses.into_iter()).map_err(jni)?;
        let groups = strings(env, summary.groups.into_iter()).map_err(jni)?;
        env.new_object(
            jni_str!("dev/nefario/weft/Summary"),
            jni_sig!((
                java.lang.String,
                java.lang.String,
                java.lang.String,
                java.lang.String[],
                java.lang.String[],
                jlong,
                jboolean,
                jboolean,
                jboolean
            ) -> void),
            &[
                JValue::Object(&server),
                JValue::Object(&network),
                JValue::Object(&name),
                JValue::Object(&addresses),
                JValue::Object(&groups),
                JValue::Long(summary.not_after.min(i64::MAX as u64) as jlong),
                JValue::Bool(summary.valid),
                JValue::Bool(summary.removed),
                JValue::Bool(summary.machine),
            ],
        )
        .map_err(jni)
    })
}

/// `defaultProfile(): String`: the local part of an enrolled profile.
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_nefario_weft_Weft_defaultProfile<'caller>(
    mut unowned: EnvUnowned<'caller>,
    _class: JClass<'caller>,
) -> JString<'caller> {
    throwing(&mut unowned, |env| {
        new_string(env, Some(&enrollment::default_profile()))
    })
}

/// `offers(members: Array<String?>): String`: for each enrolled profile, the
/// routes and DNS zones its network offers, and what became of them, as a JSON
/// array: `id`, `left_out` (why the node can't be in that network now, with
/// the others), `routes` and `zones`, as in `weft
/// status`'s enrollment (`prefix` and `via`, or `zone` and `servers`;
/// `state`: accepted, rejected, undecided or left_out, `public`, `reason`,
/// `taken_by`: the network that has the zone);
/// and what its segments carry, as `segments` (`segment`, `destination`,
/// `state`, `reason`).
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_nefario_weft_Weft_offers<'caller>(
    mut unowned: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    profiles: JObjectArray<'caller, JString<'caller>>,
) -> JString<'caller> {
    init_logging();
    throwing(&mut unowned, |env| {
        let config = combined(&members(env, &profiles)?)?;
        let json = serde_json::to_string(&enrollment::overview(&config))
            .map_err(|e| Failure::Io(io::Error::other(e)))?;
        new_string(env, Some(&json))
    })
}

/// `decide(routes: String?, names: Array<String>, accept: Boolean):
/// String`: the decisions `routes` with `names` (routes' prefixes,
/// zones, and `<segment>=<destination>`) accepted (or rejected), for `inspect` and `start`.
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_nefario_weft_Weft_decide<'caller>(
    mut unowned: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    routes: JString<'caller>,
    names: JObjectArray<'caller, JString<'caller>>,
    accept: jni::sys::jboolean,
) -> JString<'caller> {
    throwing(&mut unowned, |env| {
        let routes = optional(env, &routes)?;
        let names = strings_from(env, &names).map_err(jni)?;
        let text =
            enrollment::decide(routes.as_deref(), &names, accept).map_err(Failure::Profile)?;
        new_string(env, Some(&text))
    })
}

/// `takeZone(routes: String?, zone: String): String`: the decisions `routes`
/// with `zone` accepted, and taken from the other network that has it.
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_nefario_weft_Weft_takeZone<'caller>(
    mut unowned: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    routes: JString<'caller>,
    zone: JString<'caller>,
) -> JString<'caller> {
    throwing(&mut unowned, |env| {
        let (routes, zone) = (optional(env, &routes)?, string(env, &zone)?);
        let text = enrollment::take_zone(routes.as_deref(), &zone).map_err(Failure::Profile)?;
        new_string(env, Some(&text))
    })
}

/// `yieldZone(routes: String, zone: String): String`: the decisions `routes`
/// of a network that another one takes `zone` from (see `takeZone`).
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_nefario_weft_Weft_yieldZone<'caller>(
    mut unowned: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    routes: JString<'caller>,
    zone: JString<'caller>,
) -> JString<'caller> {
    throwing(&mut unowned, |env| {
        let (routes, zone) = (string(env, &routes)?, string(env, &zone)?);
        let text = enrollment::yield_zone(&routes, &zone).map_err(Failure::Profile)?;
        new_string(env, Some(&text))
    })
}

/// `machineDecisions(): String`: the decisions (`routes`) of a profile that
/// enrolled as a machine, stored before its state.
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_nefario_weft_Weft_machineDecisions<'caller>(
    mut unowned: EnvUnowned<'caller>,
    _class: JClass<'caller>,
) -> JString<'caller> {
    throwing(&mut unowned, |env| {
        new_string(env, Some(&enrollment::machine_decisions()))
    })
}

/// `inboundRules(profile: String): String`: the profile's own inbound
/// firewall rules, as JSON: `proto`, and if given `port`, `groups`, `cidrs`
/// and `local_cidrs`.
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_nefario_weft_Weft_inboundRules<'caller>(
    mut unowned: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    profile: JString<'caller>,
) -> JString<'caller> {
    throwing(&mut unowned, |env| {
        let rules = inbound::list(&string(env, &profile)?).map_err(Failure::Profile)?;
        let json = serde_json::to_string(&rules).map_err(|e| Failure::Io(io::Error::other(e)))?;
        new_string(env, Some(&json))
    })
}

/// `addInboundRule(profile: String, proto: String, port: String?, groups:
/// String?): String`: the profile with another rule. No `port`: every port;
/// `groups`, separated by commas, null: everyone.
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_nefario_weft_Weft_addInboundRule<'caller>(
    mut unowned: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    profile: JString<'caller>,
    proto: JString<'caller>,
    port: JString<'caller>,
    groups: JString<'caller>,
) -> JString<'caller> {
    throwing(&mut unowned, |env| {
        let (profile, proto) = (string(env, &profile)?, string(env, &proto)?);
        let (port, groups) = (optional(env, &port)?, optional(env, &groups)?);
        let text = inbound::add(&profile, &proto, port.as_deref(), groups.as_deref())
            .map_err(Failure::Profile)?;
        new_string(env, Some(&text))
    })
}

/// `removeInboundRule(profile: String, index: Int): String`: the profile
/// without the rule at `index` in `inboundRules`.
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_nefario_weft_Weft_removeInboundRule<'caller>(
    mut unowned: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    profile: JString<'caller>,
    index: jint,
) -> JString<'caller> {
    throwing(&mut unowned, |env| {
        // a negative one is no rule's either
        let index = usize::try_from(index).unwrap_or(usize::MAX);
        let text = inbound::remove(&string(env, &profile)?, index).map_err(Failure::Profile)?;
        new_string(env, Some(&text))
    })
}

/// `startEnrollment(members: Array<String?>): Long`: the enrollment
/// thread of these profiles alone, while the VPN is off (never while it runs: both would
/// renew).
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_nefario_weft_Weft_startEnrollment<'caller>(
    mut unowned: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    profiles: JObjectArray<'caller, JString<'caller>>,
) -> jlong {
    init_logging();
    throwing(&mut unowned, |env| {
        let members = members(env, &profiles)?;
        let config = combined(&members)?;
        let thread =
            Enrollment::start(&config, &members, Box::new(|_, _| Ok(()))).map_err(Failure::Io)?;
        let handle = next_handle();
        add_thread(handle, thread);
        Ok(handle)
    })
}

/// `stopEnrollment(handle: Long)`: `event` says when it has ended.
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_nefario_weft_Weft_stopEnrollment<'caller>(
    _unowned: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    handle: jlong,
) {
    if let Some(thread) = thread(handle) {
        thread.stop();
    }
}

/// Kinds of `Event`.
const EVENT_STORE: jint = 1;
const EVENT_NOTICE: jint = 2;
const EVENT_REAUTH: jint = 3;

/// `event(handle: Long): Event?`: blocks until the enrollment thread has
/// something for the app; null once it has ended (then the handle is
/// released). After a `Store`, it waits for `stored`.
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_nefario_weft_Weft_event<'caller>(
    mut unowned: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    handle: jlong,
) -> JObject<'caller> {
    let event = thread(handle).and_then(|t| t.event());
    if event.is_none()
        && let Some(threads) = THREADS.lock().unwrap().as_mut()
    {
        threads.remove(&handle);
    }
    throwing(&mut unowned, |env| {
        let (kind, profile, state, text, id, time) = match event {
            None => return Ok(JObject::null()),
            Some(Event::Store(profile, state, answer)) => {
                if let Some(thread) = THREADS
                    .lock()
                    .unwrap()
                    .as_mut()
                    .and_then(|t| t.get_mut(&handle))
                {
                    thread.storing = Some(answer);
                }
                (EVENT_STORE, profile, Some(state), None, 0, 0)
            }
            Some(Event::Notice(profile, notice)) => (
                EVENT_NOTICE,
                profile,
                None,
                Some(notice.text),
                notice.id,
                notice.time,
            ),
            Some(Event::Reauth(profile)) => (EVENT_REAUTH, profile, None, None, 0, 0),
        };
        let profile = new_string(env, Some(&profile))?;
        let state = new_string(env, state.as_ref().map(State::text))?;
        let text = new_string(env, text.as_deref())?;
        env.new_object(
            jni_str!("dev/nefario/weft/Event"),
            jni_sig!((jint, java.lang.String, java.lang.String, java.lang.String, jlong, jlong) -> void),
            &[
                JValue::Int(kind),
                JValue::Object(&profile),
                JValue::Object(&state),
                JValue::Object(&text),
                JValue::Long(id.min(i64::MAX as u64) as jlong),
                JValue::Long(time.min(i64::MAX as u64) as jlong),
            ],
        )
        .map_err(jni)
    })
}

/// `stored(handle: Long, error: String?)`: the app stored the state of the
/// last `Store` event (or couldn't, and says why).
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_nefario_weft_Weft_stored<'caller>(
    mut unowned: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    handle: jlong,
    error: JString<'caller>,
) {
    throwing(&mut unowned, |env| {
        let error = optional(env, &error)?;
        let answer = THREADS
            .lock()
            .unwrap()
            .as_mut()
            .and_then(|t| t.get_mut(&handle))
            .and_then(|t| t.storing.take());
        if let Some(answer) = answer {
            answer.answer(match error {
                None => Ok(()),
                Some(e) => Err(io::Error::other(e)),
            });
        }
        Ok(())
    })
}

/// `reauth(handle: Long, id: String): String`: start signing in again; where. Blocks
/// (network).
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_nefario_weft_Weft_reauth<'caller>(
    mut unowned: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    handle: jlong,
    id: JString<'caller>,
) -> JString<'caller> {
    throwing(&mut unowned, |env| {
        let id = string(env, &id)?;
        let thread = thread(handle).ok_or_else(|| Failure::Io(io::Error::other("not running")))?;
        let url = thread
            .reauth(&id)
            .map_err(|e| Failure::Io(io::Error::other(e)))?;
        new_string(env, Some(&url))
    })
}

/// `refresh(handle: Long, id: String): String`: ask the enrollment server for a new
/// bundle now: "updated" (it comes as a `Store` event, stored before
/// this returns), "unchanged", or "too_soon" (asked less than a minute
/// before). Throws `IOException` if the server can't be asked. Blocks
/// (network).
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_nefario_weft_Weft_refresh<'caller>(
    mut unowned: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    handle: jlong,
    id: JString<'caller>,
) -> JString<'caller> {
    throwing(&mut unowned, |env| {
        let id = string(env, &id)?;
        let thread = thread(handle).ok_or_else(|| Failure::Io(io::Error::other("not running")))?;
        let refreshed = thread
            .refresh(&id)
            .map_err(|e| Failure::Io(io::Error::other(e)))?;
        let text = match refreshed {
            enrollment::Refreshed::Updated => "updated",
            enrollment::Refreshed::Unchanged => "unchanged",
            enrollment::Refreshed::TooSoon => "too_soon",
        };
        new_string(env, Some(text))
    })
}

/// `reauthCode(handle: Long, id: String, code: String): Progress`: finish signing in
/// again (the new state comes as a `Store` event). Blocks (network).
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_nefario_weft_Weft_reauthCode<'caller>(
    mut unowned: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    handle: jlong,
    id: JString<'caller>,
    code: JString<'caller>,
) -> JObject<'caller> {
    throwing(&mut unowned, |env| {
        let (id, code) = (string(env, &id)?, string(env, &code)?);
        let result = match thread(handle) {
            Some(thread) => thread.reauth_code(&id, &code),
            None => Err(CollectError {
                message: "not running".into(),
                again: false,
            }),
        };
        progress(env, handle, None, None, result.err().as_ref())
    })
}

/// When the library is loaded: logging, and panics, before any call.
#[unsafe(no_mangle)]
pub extern "system" fn JNI_OnLoad(_vm: *mut jni::sys::JavaVM, _reserved: *mut c_void) -> jint {
    init_logging();
    jni::sys::JNI_VERSION_1_6
}

fn init_logging() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let _ = log::set_logger(&logcat::Logcat);
        log::set_max_level(log::LevelFilter::Info);
        // a panic ends the process (panic = "abort"): say why in logcat
        // first, where Android's stderr (/dev/null) would lose it
        let default = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            let text = panic_text(info);
            logcat::panicked(&text);
            write_crash(&text);
            default(info);
        }));
    });
}

/// A panic: Weft's version, the thread, where, and its message.
fn panic_text(info: &std::panic::PanicHookInfo) -> String {
    let thread = std::thread::current();
    format!(
        "Peerlark {}: thread '{}' {info}",
        env!("CARGO_PKG_VERSION"),
        thread.name().unwrap_or("<unnamed>")
    )
}

/// Where this process writes a panic for the app to show (see `crashFile`).
static CRASH_FILE: OnceLock<PathBuf> = OnceLock::new();

/// A panic, into the crash file if there is one: into a temporary file
/// first, so that the app (watching the directory) never reads half of it.
fn write_crash(text: &str) {
    let Some(path) = CRASH_FILE.get() else {
        return;
    };
    let mut temporary = path.clone().into_os_string();
    temporary.push(".tmp");
    if std::fs::write(&temporary, text).is_ok() {
        let _ = std::fs::rename(&temporary, path);
    }
}

/// `crashFile(path: String)`: where this process writes a panic, before it
/// ends, for the app to show; once, at its start.
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_nefario_weft_Weft_crashFile<'caller>(
    mut unowned: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    path: JString<'caller>,
) {
    throwing(&mut unowned, |env| {
        let _ = CRASH_FILE.set(PathBuf::from(string(env, &path)?));
        Ok(())
    })
}

/// A logger for logcat, with the lines Weft logs elsewhere (without the
/// timestamp and level, which logcat has).
mod logcat {
    #[cfg(target_os = "android")]
    use std::ffi::c_char;
    use std::ffi::{CString, c_int};

    use log::{Level, Log, Metadata, Record};

    pub struct Logcat;

    #[cfg(target_os = "android")]
    #[link(name = "log")]
    unsafe extern "C" {
        fn __android_log_write(priority: c_int, tag: *const c_char, text: *const c_char) -> c_int;
    }

    impl Log for Logcat {
        fn enabled(&self, metadata: &Metadata) -> bool {
            metadata.level() <= log::max_level()
        }

        fn log(&self, record: &Record) {
            if !self.enabled(record.metadata()) {
                return;
            }
            // android/log.h
            let priority: c_int = match record.level() {
                Level::Error => 6,
                Level::Warn => 5,
                Level::Info => 4,
                Level::Debug => 3,
                Level::Trace => 2,
            };
            // the message escapes control characters, NUL among them
            let Ok(text) = CString::new(weft::log_message(record)) else {
                return;
            };
            write(priority, &text);
        }

        fn flush(&self) {}
    }

    /// A panic (see `panic_text`), as fatal lines.
    pub fn panicked(text: &str) {
        // ANDROID_LOG_FATAL; a NUL in the message would end it early
        if let Ok(text) = CString::new(text.replace('\0', "\\0")) {
            write(7, &text);
        }
    }

    #[cfg(target_os = "android")]
    fn write(priority: c_int, text: &CString) {
        // SAFETY: both strings are NUL-terminated and outlive the call
        unsafe {
            __android_log_write(priority, c"weft".as_ptr(), text.as_ptr());
        }
    }

    /// Elsewhere (building and testing on Linux): stderr.
    #[cfg(not(target_os = "android"))]
    fn write(_priority: c_int, text: &CString) {
        eprintln!("{}", text.to_string_lossy());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_servers_from_android() {
        let servers = ["192.0.2.53", "2001:db8::53", "fe80::1%wlan0", ""].map(String::from);
        assert_eq!(
            dns_servers(&servers),
            ["192.0.2.53:53", "[2001:db8::53]:53"].map(|s| s.parse::<SocketAddr>().unwrap())
        );
    }

    #[test]
    fn local_networks_from_android() {
        // Java's longs are signed, the handles aren't
        let prefixes = ["192.168.1.0/24", "", "fd12::/64"].map(String::from);
        assert_eq!(
            local_networks(&prefixes, &[-2, 5, 7]),
            [
                ("192.168.1.0/24".parse().unwrap(), u64::MAX - 1),
                ("fd12::/64".parse().unwrap(), 7)
            ]
        );
    }

    #[test]
    fn unknown_handles_do_nothing() {
        assert!(node(12345).is_none());
    }
}
