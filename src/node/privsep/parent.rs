//! The privileged parent (see `privsep`): reads the configuration and its
//! files, creates the TUN device, binds the sockets and the local API, and
//! starts the node with all of that. Then it waits: for stop signals and
//! SIGHUP, which it passes on, and for the node's messages. It reads the
//! configuration again for every reload, and exits when the node does.

use std::{
    io,
    path::{Path, PathBuf},
    process::ExitStatus,
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};

use crossbeam_channel::{Receiver, RecvTimeoutError, Sender, bounded};

use super::{Link, Loaded, MAX_TO_PARENT, Start, ToNode, ToParent, TunInfo};
use crate::node::{Enrollments, interfaces::Discovery};
use crate::{
    dataplane::{udp::bind_sockets, websocket},
    enroll::{message::SignedBundle, state},
    node::{
        daemon::{protect_memory, warn_if_readable},
        devices::{TunDevices, Wanted},
        files,
        full_tunnel::FullTunnel,
        load_networks, logging, now,
        system_dns::SystemDns,
    },
    sys::{
        self,
        channel::{self, Channel, MAX_FDS, Passed},
        process::{Child, Killer, spawn_node},
        signals::{Signal, Signals},
        tun::Created,
    },
};

/// How long the parent waits for the node to apply a reload.
const RELOAD_TIMEOUT: Duration = Duration::from_secs(30);

/// How long the node may take to stop before the parent kills it.
const STOP_GRACE: Duration = Duration::from_secs(10);

/// Ask the node to stop, and kill it if it's still there after
/// `STOP_GRACE` (`gone` disconnects once the node closed the channel):
/// else a node that hangs would keep the parent (and the TUN device) from
/// ever going.
fn stop_node(link: &Link, killer: &Killer, gone: &Receiver<()>) {
    thread::scope(|scope| {
        // in a thread of its own: a hung node that doesn't read could
        // block the send (until it's killed, which ends it with an error)
        let sent = thread::Builder::new()
            .name("stop".into())
            .spawn_scoped(scope, || {
                let _ = link.send(&ToNode::Stop, &[]);
            });
        if sent.is_err() {
            let _ = link.send(&ToNode::Stop, &[]);
        }
        if let Err(RecvTimeoutError::Timeout) = gone.recv_timeout(STOP_GRACE) {
            log::warn!("the node didn't stop in time: killing it");
            killer.kill();
        }
    });
}

/// Who asked for a reload, and so gets the answer.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Asked {
    Signal,
    Node,
    /// The node's enrollment thread stored a new bundle.
    Enrollment,
}

/// Run the parent, until the node exits.
pub fn run(config_path: &Path) -> io::Result<()> {
    // the parent reads keys, too: memory is locked before (an inline key
    // is in the configuration itself, read just before)
    let (loaded, config) = Loaded::read(config_path, |config| {
        logging::set_level(config.log_level);
        protect_memory(config.lock_memory, false)?;
        secure_enrollment(config)
    })?;
    warn_if_readable(config_path, &config);
    if config.sandbox == crate::node::config::Sandbox::Log {
        log::warn!(
            "seccomp only logs system calls outside the allowlist (sandbox = \"log\"), instead \
             of ending Peerlark"
        );
    }
    // in one message: a device's queues (up to three handles each); the
    // sockets, the WebSocket listener and the local API's listener
    let listeners = 1 + usize::from(config.websocket_listen.is_some());
    let too_many = |setting: &str, most: usize| {
        io::Error::other(format!(
            "{setting} is too large with the sandbox: at most {most}"
        ))
    };
    if 3 * config.tun_queues > MAX_FDS {
        return Err(too_many("tun_queues", MAX_FDS / 3));
    }
    if config.udp_sockets + listeners > MAX_FDS {
        return Err(too_many("udp_sockets", MAX_FDS - listeners));
    }
    // first: so that no signal goes unnoticed while switching from waiting
    let mut signals = Signals::new()?;
    // an enrolled node whose certificate expired waits for a new one
    let (loaded, mut config) = if crate::node::must_wait(&config) {
        if !wait_for_certificate(&config, loaded)? {
            return Ok(());
        }
        Loaded::read(config_path, secure_enrollment)?
    } else {
        (loaded, config)
    };
    // before the TUN device: a node already listening there fails the
    // start
    let api = sys::api::Listener::bind(&config.local_api)?;
    // checks that the certificate, key and CAs fit, before anything is
    // created; the devices get the certificates' addresses
    let wanted = Wanted::of(&config, &load_networks(&config)?);
    let created: Vec<_> = (0..).zip(wanted.create(config.tun_queues)?).collect();
    let sockets = bind_sockets(config.listen, config.udp_sockets)?;
    let port = sockets[0].local_addr()?.port();
    let websocket = config.websocket_listen.map(websocket::bind).transpose()?;
    let addresses = wanted.addresses();
    let mut system_dns = SystemDns::new(
        created[0].1.name.clone(),
        &addresses,
        &config,
        loaded.system.usual_servers.clone(),
    );
    let mut full_tunnel = FullTunnel::new(created[0].1.name.clone());
    config.forget_files();

    let (mut ours, theirs) = Channel::pair()?;
    let mut child = spawn_node(theirs, &mut ours)
        .map_err(|e| io::Error::new(e.kind(), format!("can't start the node: {e}")))?;
    let link = Link::new(ours);
    // before the keys: the node locks its memory first
    let protect = ToNode::Protect {
        lock_memory: config.lock_memory,
    };
    let sent = link.send(&protect, &[]);
    let sent = sent.and_then(|()| created.iter().try_for_each(|c| send_device(&link, c)));
    if let Err(e) = sent {
        let _ = child.kill();
        let _ = child.wait();
        return Err(io::Error::new(
            e.kind(),
            format!("can't start the node: {e}"),
        ));
    }
    let start = ToNode::Start(Box::new(Start {
        loaded,
        sockets: sockets.len(),
        websocket: websocket.is_some(),
    }));
    let fds: Vec<Passed> = sockets
        .iter()
        .map(channel::borrow_socket)
        .chain(websocket.iter().map(channel::borrow_socket))
        .chain([channel::borrow(&api)])
        .collect();
    if let Err(e) = link.send(&start, &fds) {
        let _ = child.kill();
        let _ = child.wait();
        return Err(io::Error::new(
            e.kind(),
            format!("can't start the node: {e}"),
        ));
    }
    // the node has its own copies; the devices' queues stay open here, so
    // that they live as long as we do
    drop(fds);
    drop((start, api, websocket));
    // on Windows, the node takes a socket over only when it uses it, and
    // ours must stay open until then (see `sys::channel`)
    #[cfg(not(windows))]
    drop(sockets);
    #[cfg(windows)]
    let _sockets = sockets;
    let (names, queues) = created.into_iter().map(|(_, c)| (c.name, c.queues)).unzip();
    let mut devices = match TunDevices::new(&config, wanted.clone(), names, queues, port) {
        Ok(devices) => devices,
        Err(e) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(e);
        }
    };
    #[cfg(target_os = "linux")]
    if let Err(e) = limit(config_path, &config) {
        let _ = child.kill();
        let _ = child.wait();
        return Err(e);
    }

    let stopping = AtomicBool::new(false);
    let removed = AtomicBool::new(false);
    let signals_handle = signals.handle();
    let (reloads_tx, reloads) = bounded::<Asked>(4);
    let (replies_tx, replies) = bounded::<Result<(), String>>(1);
    let (gone_tx, gone) = bounded::<()>(0);
    let enrollments = Mutex::new(Enrollments::of(&config));
    let discovery = Discovery::new(&config);
    let (stop_watching, watching) = bounded::<()>(0);
    let killer = child.killer();
    let result = thread::scope(|scope| {
        let link = &link;
        let stopping = &stopping;
        let running = &config;
        let discovery = &discovery;
        let enrollments = &enrollments;
        let (killer, gone) = (&killer, &gone);
        let spawned = thread::Builder::new()
            .name("signals".into())
            .spawn_scoped(scope, {
                let reloads_tx = reloads_tx.clone();
                move || {
                    for signal in signals.forever() {
                        match signal {
                            Signal::Stop(name) => {
                                log::info!(signal = name; "stopping");
                                stopping.store(true, Ordering::Relaxed);
                                stop_node(link, killer, gone);
                                return;
                            }
                            Signal::Reload => {
                                let _ = reloads_tx.try_send(Asked::Signal);
                            }
                        }
                    }
                }
            })
            .and_then(|_| {
                thread::Builder::new()
                    .name("reload".into())
                    .spawn_scoped(scope, move || {
                        let tell = |underlay| link.send(&ToNode::Underlay(underlay), &[]);
                        // the network works without these, too
                        if let Err(e) = full_tunnel.apply(devices.defaults(&wanted), &tell) {
                            log::error!("{e}");
                        }
                        if let Err(e) = system_dns.apply(system_dns.wanted(running, &addresses)) {
                            log::error!("{e}");
                        }
                        loop {
                            let checks = [system_dns.next_check(), full_tunnel.next_check()];
                            let asked = match checks.into_iter().flatten().min() {
                                Some(after) => reloads.recv_timeout(after),
                                None => reloads
                                    .recv()
                                    .map_err(|_| RecvTimeoutError::Disconnected),
                            };
                            let result = match asked {
                                Ok(_) => reload(
                                    config_path,
                                    link,
                                    &replies,
                                    &mut devices,
                                    &mut full_tunnel,
                                    &mut system_dns,
                                    discovery,
                                    enrollments,
                                ),
                                Err(RecvTimeoutError::Timeout) => Ok(()),
                                Err(RecvTimeoutError::Disconnected) => return,
                            };
                            full_tunnel.check(&tell);
                            if let Some(servers) = system_dns.new_servers() {
                                let _ = link.send(&ToNode::UsualServers(servers), &[]);
                            }
                            let Ok(asked) = asked else {
                                continue;
                            };
                            if let Err(e) = &result {
                                log::error!(error:% = e; "reload failed, keeping the current configuration");
                            }
                            // whoever asked: the node keeps it for `weft status`
                            let _ = link.send(&ToNode::Reloaded(result.clone()), &[]);
                            if asked == Asked::Node {
                                let _ = link.send(&ToNode::ReloadAnswer(result), &[]);
                            }
                        }
                    })
            });
        let spawned = spawned.and_then(|_| {
            thread::Builder::new()
                .name("interfaces".into())
                .spawn_scoped(scope, move || {
                    discovery.watch(&watching, |list| {
                        let _ = link.send(&ToNode::Interfaces(list), &[]);
                    });
                })
        });
        let result = spawned.and_then(|_| {
            serve(
                link,
                &reloads_tx,
                &replies_tx,
                enrollments,
                stopping,
                &removed,
            )
        });
        // the node is gone (or misbehaved): so are the other threads
        link.close();
        signals_handle.close();
        drop(gone_tx);
        drop(stop_watching);
        drop(reloads_tx);
        drop(replies_tx);
        result
    });
    let status = wait(&mut child, result.is_err())?;
    result?;
    if removed.load(Ordering::Relaxed) {
        return Err(io::Error::other(
            "the enrollment server removed this device from the network",
        ));
    }
    if !status.success() {
        return Err(io::Error::other(format!("the node stopped: {status}")));
    }
    if !stopping.load(Ordering::Relaxed) {
        return Err(io::Error::other("the node stopped on its own"));
    }
    Ok(())
}

/// Drop the capabilities we don't need anymore (see
/// `sandbox::limit_parent`), and check that we can still read the files a
/// reload reads: without `CAP_DAC_OVERRIDE`, file permissions apply to us
/// even as root, e.g. to a key owned by another user with mode 600 (as
/// with files mounted into a container), which was readable at startup.
#[cfg(target_os = "linux")]
fn limit(config_path: &Path, config: &crate::node::config::Config) -> io::Result<()> {
    crate::node::sandbox::limit_parent(config.lock_memory)?;
    let files = config.sources().filter_map(|source| source.path());
    // a renewal's new key comes and goes
    let enrollment: Vec<_> = config
        .enrollment_files()
        .into_iter()
        .filter(|f| f.exists())
        .collect();
    let files = files.chain(enrollment.iter().map(std::path::PathBuf::as_path));
    for file in std::iter::once(config_path).chain(files) {
        if let Err(e) = std::fs::File::open(file) {
            let hint = if e.kind() == io::ErrorKind::PermissionDenied {
                ". Peerlark drops its capabilities once it's set up, so file permissions apply to it \
                 even as root: make the user Peerlark runs as own the file (e.g. chown root)"
            } else {
                ""
            };
            return Err(io::Error::new(
                e.kind(),
                format!("{}: {e}{hint}", file.display()),
            ));
        }
    }
    for dir in config.enrollment_dirs() {
        state::check_writable(dir)?;
    }
    Ok(())
}

/// On Windows, the enrollments' state directories and files for
/// administrators only, before the key is read (see `state::secure`): one
/// that an older `weft enroll` created let Users read the key.
pub(crate) fn secure_enrollment(config: &crate::node::config::Config) -> io::Result<()> {
    #[cfg(windows)]
    for dir in config.enrollment_dirs() {
        crate::enroll::state::secure(dir)?;
    }
    #[cfg(not(windows))]
    let _ = config;
    Ok(())
}

/// Take the node's messages until it closes the channel.
#[allow(clippy::too_many_arguments)]
fn serve(
    link: &Link,
    reloads: &Sender<Asked>,
    replies: &Sender<Result<(), String>>,
    enrollments: &Mutex<Enrollments>,
    stopping: &AtomicBool,
    removed: &AtomicBool,
) -> io::Result<()> {
    loop {
        let Some((message, fds)) = link.recv::<ToParent>(MAX_TO_PARENT)? else {
            return Ok(());
        };
        if !fds.is_empty() {
            return Err(io::Error::other("the node sent file descriptors"));
        }
        match message {
            ToParent::Started => log::debug!("the node started"),
            ToParent::Reloaded(result) => {
                // dropped if nobody waits for it anymore (timed out)
                let _ = replies.try_send(result);
            }
            ToParent::ReloadRequest => {
                if reloads.try_send(Asked::Node).is_err() {
                    link.send(
                        &ToNode::ReloadAnswer(Err("too many reloads at once".into())),
                        &[],
                    )?;
                }
            }
            message @ (ToParent::StoreKey(..) | ToParent::StoreBundle(..)) => {
                let known = enrollments
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();
                let Some((dir, bundle)) = store(link, &known, message)? else {
                    continue;
                };
                if bundle.bundle().network.is_none() && !known.others_run(&dir) {
                    removed.store(true, Ordering::Relaxed);
                    stopping.store(true, Ordering::Relaxed);
                    link.send(&ToNode::Stop, &[])?;
                } else {
                    // if the queue is full, a queued reload reads it too
                    let _ = reloads.try_send(Asked::Enrollment);
                }
            }
        }
    }
}

/// Store what an enrolled node's thread sends (a bundle checked again: the
/// node may be compromised, so it doesn't say where to store it either),
/// and answer it. Returns the enrollment's directory and the stored bundle.
fn store(
    link: &Link,
    enrollments: &Enrollments,
    message: ToParent,
) -> io::Result<Option<(PathBuf, SignedBundle)>> {
    let (ToParent::StoreKey(named, _) | ToParent::StoreBundle(named, _)) = &message else {
        unreachable!("only StoreKey and StoreBundle");
    };
    let Some(dir) = enrollments.dirs.iter().find(|dir| *dir == named) else {
        link.send(&ToNode::Stored(Err("not enrolled there".into())), &[])?;
        return Ok(None);
    };
    let (result, bundle) = match message {
        ToParent::StoreKey(_, key) => (
            files::decode_key(files::LABEL_PRIVATE_KEY, &key.0)
                .and_then(|key| state::store_new_key(dir, &key)),
            None,
        ),
        ToParent::StoreBundle(_, bytes) => match state::store_checked(dir, &bytes, now()) {
            Ok(bundle) => (Ok(()), Some(bundle)),
            Err(e) => (Err(e), None),
        },
        _ => unreachable!("only StoreKey and StoreBundle"),
    };
    link.send(&ToNode::Stored(result.map_err(|e| e.to_string())), &[])?;
    Ok(bundle.map(|bundle| (dir.clone(), bundle)))
}

/// How waiting for a certificate ended (see `wait_for_certificate`).
enum Waited {
    /// A bundle with a valid certificate is stored.
    Ready,
    Removed,
    /// The node is gone (after a stop signal, or on its own).
    Gone,
}

/// An enrolled node whose certificate expired: run a node that only waits
/// for a new one (`ToNode::Wait`), with the local API, but no TUN device
/// or sockets. True once a valid certificate is stored, false after a stop
/// signal.
fn wait_for_certificate(config: &crate::node::config::Config, loaded: Loaded) -> io::Result<bool> {
    log::warn!("{}", crate::node::WAITING);
    let mut signals = Signals::new()?;
    let api = sys::api::Listener::bind(&config.local_api)?;
    let (mut ours, theirs) = Channel::pair()?;
    let mut child = spawn_node(theirs, &mut ours)
        .map_err(|e| io::Error::new(e.kind(), format!("can't start the node: {e}")))?;
    let link = Link::new(ours);
    // before the keys: the node locks its memory first
    let protect = ToNode::Protect {
        lock_memory: config.lock_memory,
    };
    if let Err(e) = link.send(&protect, &[]) {
        let _ = child.kill();
        let _ = child.wait();
        return Err(io::Error::new(
            e.kind(),
            format!("can't start the node: {e}"),
        ));
    }
    if let Err(e) = link.send(&ToNode::Wait(Box::new(loaded)), &[channel::borrow(&api)]) {
        let _ = child.kill();
        let _ = child.wait();
        return Err(io::Error::new(
            e.kind(),
            format!("can't start the node: {e}"),
        ));
    }
    // the node has its own copy
    drop(api);
    let stopping = AtomicBool::new(false);
    let signals_handle = signals.handle();
    let enrollments = Enrollments::of(config);
    let (gone_tx, gone) = bounded::<()>(0);
    let killer = child.killer();
    let result = thread::scope(|scope| {
        let link = &link;
        let stopping = &stopping;
        let (killer, gone) = (&killer, &gone);
        let spawned =
            thread::Builder::new()
                .name("signals".into())
                .spawn_scoped(scope, move || {
                    for signal in signals.forever() {
                        if let Signal::Stop(name) = signal {
                            log::info!(signal = name; "stopping");
                            stopping.store(true, Ordering::Relaxed);
                            stop_node(link, killer, gone);
                            return;
                        }
                    }
                });
        let result = spawned.and_then(|_| serve_waiting(link, &enrollments));
        link.close();
        signals_handle.close();
        drop(gone_tx);
        result
    });
    let status = wait(&mut child, result.is_err())?;
    match result? {
        Waited::Ready => {
            log::info!("got a new certificate, starting");
            Ok(true)
        }
        Waited::Removed => Err(io::Error::other(
            "the enrollment server removed this device from the network",
        )),
        Waited::Gone if stopping.load(Ordering::Relaxed) => Ok(false),
        Waited::Gone => Err(io::Error::other(format!(
            "the node stopped on its own while waiting: {status}"
        ))),
    }
}

/// The waiting node's messages, until a valid certificate is stored (then
/// it's told to stop), the device was removed everywhere, or the node is
/// gone.
fn serve_waiting(link: &Link, enrollments: &Enrollments) -> io::Result<Waited> {
    loop {
        let Some((message, fds)) = link.recv::<ToParent>(MAX_TO_PARENT)? else {
            return Ok(Waited::Gone);
        };
        if !fds.is_empty() {
            return Err(io::Error::other("the node sent file descriptors"));
        }
        match message {
            ToParent::ReloadRequest => {
                link.send(&ToNode::ReloadAnswer(Err(crate::node::WAITING.into())), &[])?
            }
            ToParent::Started | ToParent::Reloaded(_) => {
                return Err(io::Error::other(
                    "a message the node can't send while waiting",
                ));
            }
            message @ (ToParent::StoreKey(..) | ToParent::StoreBundle(..)) => {
                let Some((dir, bundle)) = store(link, enrollments, message)? else {
                    continue;
                };
                let waited = if bundle.bundle().network.is_none() {
                    if enrollments.others_wait(&dir) {
                        continue;
                    }
                    Waited::Removed
                } else if state::certificate_valid(&bundle, now()) {
                    Waited::Ready
                } else {
                    continue;
                };
                link.send(&ToNode::Stop, &[])?;
                return Ok(waited);
            }
        }
    }
}

/// Hand the node a TUN device with its number, for the next `Start` or
/// `Reload`.
fn send_device(link: &Link, (number, device): &(u8, Created)) -> io::Result<()> {
    let info = ToNode::Tun(TunInfo {
        number: *number,
        queues: device.queues.len(),
        handles_per_queue: device.queues[0].handles().len(),
        vnet_hdr: device.vnet_hdr,
        udp_offload: device.udp_offload,
        name: device.name.clone(),
    });
    let handles = device.queues.iter().flat_map(|queue| queue.handles());
    // a conversion only on Windows
    #[allow(clippy::useless_conversion)]
    let handles: Vec<Passed> = handles.map(Passed::from).collect();
    link.send(&info, &handles)
}

/// Read the configuration again, have the node apply it, with a TUN device
/// for every new network, and then the devices' MTU, addresses and routes
/// where they changed (see `TunDevices`).
#[allow(clippy::too_many_arguments)]
fn reload(
    config_path: &Path,
    link: &Link,
    replies: &Receiver<Result<(), String>>,
    devices: &mut TunDevices,
    full_tunnel: &mut FullTunnel,
    system_dns: &mut SystemDns,
    discovery: &Discovery,
    enrollments: &Mutex<Enrollments>,
) -> Result<(), String> {
    let (loaded, config) =
        Loaded::read(config_path, secure_enrollment).map_err(|e| e.to_string())?;
    warn_if_readable(config_path, &config);
    if crate::node::must_wait(&config) {
        return Err(crate::node::WAITING.into());
    }
    // those of the new configuration, too, from now on: the node may store
    // something in them right away
    let new = Enrollments::of(&config);
    {
        let mut known = enrollments.lock().unwrap_or_else(|e| e.into_inner());
        for dir in &new.dirs {
            if !known.dirs.contains(dir) {
                state::check_writable(dir).map_err(|e| e.to_string())?;
                known.dirs.push(dir.clone());
            }
        }
    }
    let networks = load_networks(&config).map_err(|e| e.to_string())?;
    let wanted = Wanted::of(&config, &networks);
    drop(networks);
    let (change, created) = devices.prepare(wanted.clone()).map_err(|e| e.to_string())?;
    // an answer that came too late for an earlier reload
    while replies.try_recv().is_ok() {}
    let numbers = change.numbers().to_vec();
    created
        .iter()
        .try_for_each(|device| send_device(link, device))
        .and_then(|()| link.send(&ToNode::Reload(Box::new(loaded), numbers), &[]))
        .map_err(|e| e.to_string())?;
    replies
        .recv_timeout(RELOAD_TIMEOUT)
        .map_err(|_| "the node didn't apply the configuration".to_string())??;
    *enrollments.lock().unwrap_or_else(|e| e.into_inner()) = new;
    discovery.set(&config);
    let zones = system_dns.wanted(&config, &wanted.addresses());
    full_tunnel.leave(&devices.leaving(&change));
    let queues = created.into_iter().map(|(n, c)| (n, c.queues)).collect();
    devices.apply(change, queues).map_err(|e| e.to_string())?;
    logging::set_level(config.log_level);
    // the zones, too, if there can't be a default route
    let tunnel = full_tunnel.apply(devices.defaults(&wanted), &|underlay| {
        link.send(&ToNode::Underlay(underlay), &[])
    });
    let dns = system_dns.apply(zones);
    tunnel.and(dns).map_err(|e| e.to_string())
}

/// Wait for the node to exit; kill it first if it misbehaved.
/// Wait for the node to exit, once it closed the channel (or misbehaved,
/// with `kill`). A node that closes the channel but doesn't exit is killed
/// after `STOP_GRACE`, as in `stop_node`.
fn wait(child: &mut Child, kill: bool) -> io::Result<ExitStatus> {
    if kill {
        let _ = child.kill();
    } else if !child.exits_within(STOP_GRACE)? {
        log::warn!("the node closed its channel but didn't exit: killing it");
        let _ = child.kill();
    }
    child.wait()
}
