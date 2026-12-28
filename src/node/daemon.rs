//! Running the node from the command line (`weft run`): reads the
//! configuration file (again on `weft reload` through the local API, and
//! on Linux, macOS and FreeBSD on SIGHUP), protects the process's memory,
//! and runs the node until told to stop: SIGINT or SIGTERM, on Windows
//! Ctrl-C, Ctrl-Break or closing the console.
//!
//! With the sandbox, the node runs in a process of its own, started by a
//! privileged parent (see `privsep`); otherwise in this one.

use std::{
    io,
    path::Path,
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
};

use crossbeam_channel::RecvTimeoutError;

use super::privsep;
use super::{
    Enrollments, SystemInfo,
    api::{self, Request, Response},
    config::Config,
    files,
    full_tunnel::FullTunnel,
    instance::{Prepared, Tun},
    invalid, logging,
    system_dns::SystemDns,
};
use crate::node::interfaces::Discovery;
use crate::{
    enroll::{
        agent::{self, FileStore, SignIn},
        https::{self, Https},
        message::SignedBundle,
    },
    sys::{
        self,
        signals::{Signal, Signals},
        tun::Route,
    },
    util::prefix::Prefix,
};

/// Warn if the configuration holds a secret but others may read it. Only
/// a warning, since Weft never checked this before.
#[cfg(unix)]
pub(super) fn warn_if_readable(path: &Path, config: &Config) {
    use std::os::unix::fs::PermissionsExt;
    if !config.has_inline_secrets() {
        return;
    }
    if let Ok(meta) = std::fs::metadata(path)
        && meta.permissions().mode() & 0o077 != 0
    {
        log::warn!(
            file:% = path.display(),
            mode = format!("{:o}", meta.permissions().mode() & 0o777).as_str();
            "the configuration holds an inline key or PSK, but others can read it: chmod 600 it"
        );
    }
}

/// Not on Windows yet, whose access rights are lists (ACLs).
#[cfg(not(unix))]
pub(super) fn warn_if_readable(_path: &Path, _config: &Config) {}

/// Settings that promise more than this system can do yet must be turned
/// off explicitly, so that a configuration never claims what doesn't
/// happen.
#[cfg(not(target_os = "linux"))]
pub(crate) fn check_supported(config: &Config) -> io::Result<()> {
    #[cfg(windows)]
    const NO_LOCK: &str = "lock_memory = true isn't supported on Windows yet: Peerlark can't keep its \
                           keys out of the page file here. Only if that's acceptable on this \
                           machine (no page file, or an encrypted disk), set lock_memory = false.";
    #[cfg(target_os = "macos")]
    const NO_LOCK: &str = "lock_memory = true isn't supported on macOS yet: Peerlark can't keep its \
                           keys out of swap here. macOS encrypts its swap, so they aren't \
                           readable from the disk: set lock_memory = false.";
    #[cfg(not(target_os = "freebsd"))]
    if config.lock_memory {
        return Err(invalid(NO_LOCK));
    }
    // no sandbox for the node yet: a configuration that asks for one
    // mustn't run without it
    #[cfg(target_os = "freebsd")]
    if config.sandbox.enabled() {
        return Err(invalid(
            "the node's sandbox isn't supported on FreeBSD yet: set sandbox = false",
        ));
    }
    // the node's sandbox is an AppContainer on Windows and a Seatbelt
    // profile on macOS, neither of which has a log mode
    if config.sandbox == super::config::Sandbox::Log {
        return Err(invalid(
            "sandbox = \"log\" is only for Linux: set sandbox = true (or false, only to debug)",
        ));
    }
    Ok(())
}

/// Keep secrets out of swap and core dumps, warning if they may be
/// swapped out (unless `quiet`: the parent warned already). Runs before any
/// secret is loaded.
pub(super) fn protect_memory(lock: bool, quiet: bool) -> io::Result<()> {
    sys::memory::no_dumps()?;
    if !lock {
        if !quiet {
            log::warn!("memory isn't locked (lock_memory = false): keys may be swapped out");
        }
        return Ok(());
    }
    sys::memory::lock_all().map_err(|reason| {
        invalid(format!(
            "can't lock memory ({reason}). Peerlark locks its memory so that keys can't end up in swap. \
             {} Only if swapping is acceptable on this machine (no swap, or encrypted swap), set \
             lock_memory = false.",
            sys::memory::LOCK_HINT
        ))
    })
}

/// What a reload may change about the TUN device we created: its MTU,
/// addresses and routes. Set by whoever reloads (the node may not be able to, see
/// `privsep`), once the node took the new configuration.
pub(super) struct DeviceSettings {
    name: String,
    current: Mutex<Wanted>,
}

/// What a configuration wants of the device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Wanted {
    mtu: u16,
    /// Ours in all networks, as the certificates have them.
    pub(super) addresses: Vec<Prefix>,
    /// The networks routed to the device, but the addresses'.
    routes: Vec<Route>,
}

impl Wanted {
    /// Loads the networks' certificates for the addresses.
    pub(super) fn of(config: &Config) -> io::Result<Wanted> {
        let addresses = super::all_addresses(&super::load_networks(config)?);
        Ok(Wanted::with(config, addresses))
    }

    pub(super) fn with(config: &Config, addresses: Vec<Prefix>) -> Wanted {
        Wanted {
            mtu: config.mtu,
            routes: config.device_routes(),
            addresses,
        }
    }
}

impl DeviceSettings {
    /// The device `name`, set up as it was `wanted`.
    pub(super) fn new(name: String, wanted: Wanted) -> DeviceSettings {
        DeviceSettings {
            name,
            current: Mutex::new(wanted),
        }
    }

    /// Once the node took a reloaded configuration (with the MTU for its
    /// tunnels, its networks and its routes), set the device's MTU,
    /// addresses and routes as it wants them, where they changed: new ones
    /// first, then the old ones go.
    pub(super) fn apply(&self, wanted: Wanted) -> io::Result<()> {
        let mut current = self.current.lock().unwrap_or_else(|e| e.into_inner());
        change_device(&mut current, wanted, &System(&self.name))
    }
}

/// The device's settings, as the system changes them (tests have others).
trait Device {
    fn set_mtu(&self, mtu: u16) -> io::Result<()>;
    /// Already there is fine, here and for `add_route`; already gone for
    /// the others.
    fn add_address(&self, address: Prefix) -> io::Result<()>;
    fn delete_address(&self, address: Prefix) -> io::Result<()>;
    fn add_route(&self, route: Route) -> io::Result<()>;
    fn delete_route(&self, route: Route) -> io::Result<()>;
}

/// The device of this name.
struct System<'a>(&'a str);

impl Device for System<'_> {
    fn set_mtu(&self, mtu: u16) -> io::Result<()> {
        sys::tun::set_mtu(self.0, mtu)
    }

    fn add_address(&self, address: Prefix) -> io::Result<()> {
        sys::tun::add_address(self.0, address)
    }

    fn delete_address(&self, address: Prefix) -> io::Result<()> {
        sys::tun::delete_address(self.0, address)
    }

    fn add_route(&self, route: Route) -> io::Result<()> {
        sys::tun::add_route(self.0, route)
    }

    fn delete_route(&self, route: Route) -> io::Result<()> {
        sys::tun::delete_route(self.0, route)
    }
}

/// Change the device from `current` to `wanted`; `current` is always what
/// it has, also after an error.
fn change_device(current: &mut Wanted, wanted: Wanted, device: &impl Device) -> io::Result<()> {
    let failed = |what: &str, e: io::Error| {
        io::Error::new(
            e.kind(),
            format!(
                "the node took the new configuration, but the TUN device's {what} couldn't be \
                 set: {e}"
            ),
        )
    };
    if current.mtu != wanted.mtu {
        device.set_mtu(wanted.mtu).map_err(|e| failed("MTU", e))?;
        current.mtu = wanted.mtu;
    }
    for &address in &wanted.addresses {
        if !current.addresses.contains(&address) {
            device
                .add_address(address)
                .map_err(|e| failed("addresses", e))?;
            current.addresses.push(address);
        }
    }
    let add = |current: &mut Vec<Route>| {
        for &route in &wanted.routes {
            if !current.iter().any(|r| r.prefix == route.prefix) {
                device.add_route(route).map_err(|e| failed("routes", e))?;
                current.push(route);
            }
        }
        Ok::<_, io::Error>(())
    };
    add(&mut current.routes)?;
    for route in current.routes.clone() {
        if !wanted.routes.contains(&route) {
            device
                .delete_route(route)
                .map_err(|e| failed("routes", e))?;
            current.routes.retain(|&r| r != route);
        }
    }
    // the same prefix, but it yields now (or no longer): not every system
    // can have both
    add(&mut current.routes)?;
    let old: Vec<Prefix> = current.addresses.clone();
    let mut deleted = false;
    for address in old {
        if !wanted.addresses.contains(&address) {
            device
                .delete_address(address)
                .map_err(|e| failed("addresses", e))?;
            current.addresses.retain(|&a| a != address);
            deleted = true;
        }
    }
    if deleted {
        // Linux takes others along with an address: those in the same IPv4
        // network that came later
        for &address in &wanted.addresses {
            device
                .add_address(address)
                .map_err(|e| failed("addresses", e))?;
        }
    }
    *current = wanted;
    Ok(())
}

/// Let peers through the system's firewall, and set it up around the
/// TUN device `name` as the configuration says (see `sys::firewall`; only
/// Windows has one in the way). Kept so until dropped.
pub(super) fn open_firewall(
    config: &Config,
    port: u16,
    name: &str,
) -> io::Result<sys::firewall::Firewall> {
    use super::config::NetworkCategory;
    use sys::firewall::Category;
    let category = match config.windows_network_category {
        NetworkCategory::Private => Some(Category::Private),
        NetworkCategory::Public => Some(Category::Public),
        NetworkCategory::Unset => None,
    };
    sys::firewall::open(port, name, config.windows_firewall_bypass, category)
        .map_err(|e| io::Error::new(e.kind(), format!("can't set up the firewall: {e}")))
}

/// Run a node with the given configuration file, until told to stop.
/// Errors are logged, and end the process. `stop_with_stdin`: the end of
/// standard input stops it like a signal.
pub fn run(config_path: &Path, stop_with_stdin: bool) -> io::Result<()> {
    logging::init();
    if stop_with_stdin {
        sys::signals::stop_with_stdin()?;
    }
    if let Err(e) = run_node(config_path) {
        log::error!("{e}");
        std::process::exit(1);
    }
    Ok(())
}

/// The command line's node: reads the configuration file (again on
/// SIGHUP or `weft reload`), protects its memory, and runs the node: with
/// the sandbox in a process of its own.
fn run_node(config_path: &Path) -> io::Result<()> {
    let mut config = Config::load(config_path).map_err(invalid)?;
    #[cfg(not(target_os = "linux"))]
    check_supported(&config)?;
    // before anything looks a name up
    super::system_dns::recover();
    if config.sandbox.enabled() {
        return privsep::parent::run(config_path);
    }
    logging::set_level(config.log_level);
    warn_if_readable(config_path, &config);
    protect_memory(config.lock_memory, false)?;
    log::warn!("no sandbox (sandbox = false): only for debugging");
    let mut signals = Signals::new()?;
    // everything from the file system the node needs, now
    privsep::parent::secure_enrollment(&config)?;
    config.set_system_dns(super::resolver::check().err());
    config.no_default_route = sys::default_route::check().err();
    config.finish_renewal();
    config.warn_exposed_secrets();
    config.read_files(files::read_secret)?;
    // an enrolled node whose certificate expired waits for a new one
    if crate::node::must_wait(&config) {
        if !wait_for_certificate(&config)? {
            return Ok(());
        }
        config = reload(config_path)?;
    }
    // before the TUN device: a node already listening there fails the
    // start
    let api = sys::api::Listener::bind(&config.local_api)?;
    let sign_in = SignIn::default();
    let agents = agent::agents(&config, &sign_in)?;
    let enrolled = !agents.is_empty();
    let roots = match enrolled {
        true => https::system_roots()?,
        false => https::no_roots(),
    };
    let enrollments = Mutex::new(Enrollments::of(&config));
    let proxy = config.enrollment_proxy();
    let system = SystemInfo::read(&config)?;
    let lookup = super::enrollment_lookup(&config, &system);
    let prepared = Prepared::new(config, &system, Tun::Create)?;
    let set_up = Wanted::with(prepared.config(), prepared.addresses().to_vec());
    let device = DeviceSettings::new(prepared.tun_name().into(), set_up);
    let _firewall = open_firewall(prepared.config(), prepared.port(), prepared.tun_name())?;
    let mut system_dns = SystemDns::new(
        prepared.tun_name().into(),
        prepared.addresses(),
        prepared.config(),
        system.usual_servers,
    );
    if let Err(e) = system_dns.apply(system_dns.wanted(prepared.config(), prepared.addresses())) {
        log::error!("{e}");
    }
    // in this process, its sockets know already
    let tell = |_| Ok(());
    let mut full_tunnel = FullTunnel::new(prepared.tun_name().into());
    if let Err(e) = full_tunnel.apply(FullTunnel::wanted(prepared.config()), &tell) {
        log::error!("{e}");
    }
    let discovery = Discovery::new(prepared.config());
    let node = prepared.start()?;
    let signals_handle = signals.handle();
    let api_handle = api.handle();
    // one at a time, whether by signal or the local API
    let reloading = Mutex::new((full_tunnel, system_dns));
    // never full: a reload tells the enrollment thread, which may be the
    // one that reloads
    let (stop_agent, commands) = crossbeam_channel::unbounded();
    let reload_now = || {
        let mut reloading = reloading.lock().unwrap_or_else(|e| e.into_inner());
        let (full_tunnel, system_dns) = &mut *reloading;
        let reloaded = reload(config_path).and_then(|config| {
            let (level, wanted) = (config.log_level, Wanted::of(&config)?);
            let zones = system_dns.wanted(&config, &wanted.addresses);
            let defaults = FullTunnel::wanted(&config);
            discovery.set(&config);
            let agents = match enrolled {
                true => agent::agents(&config, &sign_in)?,
                false => Vec::new(),
            };
            let known = Enrollments::of(&config);
            node.reload(config)?;
            *enrollments.lock().unwrap_or_else(|e| e.into_inner()) = known;
            let _ = stop_agent.send(agent::Command::Agents(agents));
            device.apply(wanted)?;
            // the zones, too, if there can't be a default route
            let tunnel = full_tunnel.apply(defaults, &tell);
            system_dns.apply(zones).and(tunnel)?;
            if let Some(servers) = system_dns.new_servers() {
                node.usual_servers(servers);
            }
            Ok(level)
        });
        node.reloaded(reloaded.as_ref().map(|_| ()).map_err(ToString::to_string));
        match reloaded {
            Ok(level) => {
                logging::set_level(level);
                Ok(())
            }
            Err(e) => {
                log::error!(error:% = e; "reload failed, keeping the current configuration");
                Err(e)
            }
        }
    };
    let removed = AtomicBool::new(false);
    let (stop_dns, dns_stopped) = crossbeam_channel::bounded::<()>(0);
    let (stop_watching, watching) = crossbeam_channel::bounded::<()>(0);
    // `weft reauth`, through the local API to the enrollment thread
    let reauth = enrolled.then(|| stop_agent.clone());
    let sign_in = &sign_in;
    let enrollments = &enrollments;
    thread::scope(|scope| {
        let reload_now = &reload_now;
        let removal = &removed;
        let node = &node;
        let spawned = thread::Builder::new()
            .name("signals".into())
            .spawn_scoped(scope, move || {
                for signal in signals.forever() {
                    match signal {
                        Signal::Stop(name) => {
                            log::info!(signal = name; "stopping");
                            node.stop();
                            return;
                        }
                        Signal::Reload => {
                            let _ = reload_now();
                        }
                    }
                }
            })
            .and_then(|_| {
                thread::Builder::new()
                    .name("api".into())
                    .spawn_scoped(scope, move || {
                        api::serve(&api, |request| match request {
                            Request::Reload => match reload_now() {
                                Ok(()) => Response::ok(),
                                Err(e) => Response::error(e.to_string()),
                            },
                            Request::Status => {
                                Response::status_of(node.status().map(|mut status| {
                                    sign_in.fill(&mut status);
                                    status
                                }))
                            }
                            Request::Hostmap => Response::hostmap_of(node.hostmap()),
                            Request::Relay => Response::relay_of(node.relay()),
                            Request::Conntrack { peer } => {
                                Response::conntrack_of(node.conntrack(peer))
                            }
                            request @ (Request::Reauth { .. }
                            | Request::ReauthCode { .. }
                            | Request::Refresh { .. }) => {
                                agent::api_reauth(reauth.as_ref(), request)
                            }
                        })
                    })
            });
        // other DNS servers of the system or another network, or someone who
        // changed its settings
        let reloading = &reloading;
        let spawned = spawned.and_then(|_| {
            thread::Builder::new()
                .name("system".into())
                .spawn_scoped(scope, move || {
                    let check = super::full_tunnel::CHECK.min(super::system_dns::CHECK);
                    while let Err(RecvTimeoutError::Timeout) = dns_stopped.recv_timeout(check) {
                        let mut reloading = reloading.lock().unwrap_or_else(|e| e.into_inner());
                        let (full_tunnel, system_dns) = &mut *reloading;
                        full_tunnel.check(&tell);
                        if let Some(servers) = system_dns.new_servers() {
                            node.usual_servers(servers);
                        }
                    }
                })
        });
        let discovery = &discovery;
        let spawned = spawned.and_then(|_| {
            thread::Builder::new()
                .name("interfaces".into())
                .spawn_scoped(scope, move || {
                    discovery.watch(&watching, |list| node.interfaces(list));
                })
        });
        let spawned = spawned.and_then(|_| match enrolled {
            true => thread::Builder::new()
                .name("enroll".into())
                .spawn_scoped(scope, move || {
                    let store = FileStore {
                        apply: |dir: &Path, bundle: &SignedBundle| {
                            let others = || {
                                let known = enrollments.lock();
                                known.unwrap_or_else(|e| e.into_inner()).others_run(dir)
                            };
                            if bundle.bundle().network.is_none() && !others() {
                                removal.store(true, Ordering::Relaxed);
                                node.stop();
                                Ok(())
                            } else {
                                reload_now()
                            }
                        },
                    };
                    // out of the tunnel, whatever the system's routes are
                    let https = Https::node(&roots, lookup, &proxy);
                    if let Err(e) = agent::run(agents, https, store, &commands, true) {
                        log::error!(error:% = e; "enrollment failed");
                    }
                })
                .map(|_| ()),
            false => Ok(()),
        });
        // stopped by a signal, or by an error; either way (or if a thread
        // didn't start), the other threads are done
        let result = spawned.and_then(|_| node.wait());
        signals_handle.close();
        api_handle.close();
        drop(stop_dns);
        drop(stop_watching);
        let _ = stop_agent.send(agent::Command::Stop);
        result?;
        if removal.load(Ordering::Relaxed) {
            return Err(io::Error::other(
                "the enrollment server removed this device from the network",
            ));
        }
        Ok(())
    })
}

/// An enrolled node whose certificate expired: only the enrollment thread
/// and the local API, until a valid certificate is stored. False after a
/// stop signal.
fn wait_for_certificate(config: &Config) -> io::Result<bool> {
    log::warn!("{}", crate::node::WAITING);
    let agents = agent::agents(config, &SignIn::default())?;
    let enrollments = Enrollments::of(config);
    let https = Https::with_proxy(&https::system_roots()?, &config.enrollment_proxy());
    let mut signals = Signals::new()?;
    let api = sys::api::Listener::bind(&config.local_api)?;
    let (signals_handle, api_handle) = (signals.handle(), api.handle());
    let (stop_agent, commands) = crossbeam_channel::bounded(4);
    let reauth = stop_agent.clone();
    let (ready, removed) = (AtomicBool::new(false), AtomicBool::new(false));
    let store = FileStore {
        apply: |dir: &Path, bundle: &SignedBundle| {
            if bundle.bundle().network.is_none() {
                removed.store(!enrollments.others_wait(dir), Ordering::Relaxed);
            } else if crate::enroll::state::certificate_valid(bundle, crate::node::now()) {
                ready.store(true, Ordering::Relaxed);
                let _ = stop_agent.try_send(agent::Command::Stop);
            }
            Ok(())
        },
    };
    let stop_on_signal = stop_agent.clone();
    thread::scope(|scope| {
        let api = &api;
        let spawned = thread::Builder::new()
            .name("signals".into())
            .spawn_scoped(scope, move || {
                for signal in signals.forever() {
                    if let Signal::Stop(name) = signal {
                        log::info!(signal = name; "stopping");
                        let _ = stop_on_signal.try_send(agent::Command::Stop);
                        return;
                    }
                }
            })
            .and_then(|_| {
                thread::Builder::new()
                    .name("api".into())
                    .spawn_scoped(scope, move || {
                        api::serve(api, |request| match request {
                            request @ (Request::Reauth { .. }
                            | Request::ReauthCode { .. }
                            | Request::Refresh { .. }) => agent::api_reauth(Some(&reauth), request),
                            _ => Response::error(crate::node::WAITING),
                        })
                    })
            });
        let result = spawned.and_then(|_| agent::run(agents, https, store, &commands, false));
        signals_handle.close();
        api_handle.close();
        result
    })?;
    if removed.load(Ordering::Relaxed) {
        return Err(io::Error::other(
            "the enrollment server removed this device from the network",
        ));
    }
    let ready = ready.load(Ordering::Relaxed);
    if ready {
        log::info!("got a new certificate, starting");
    }
    Ok(ready)
}

/// Read the configuration file again (on SIGHUP or `weft reload`), for
/// `Node::reload`.
fn reload(path: &Path) -> io::Result<Config> {
    let mut config = Config::load(path).map_err(invalid)?;
    warn_if_readable(path, &config);
    privsep::parent::secure_enrollment(&config)?;
    config.set_system_dns(super::resolver::check().err());
    config.no_default_route = sys::default_route::check().err();
    config.finish_renewal();
    config.warn_exposed_secrets();
    config.read_files(files::read_secret)?;
    if super::must_wait(&config) {
        return Err(io::Error::other(super::WAITING));
    }
    Ok(config)
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use super::*;

    /// A device that does what Linux does.
    #[derive(Default)]
    struct Linux(RefCell<(Vec<Prefix>, Vec<Route>)>);

    impl Device for Linux {
        fn set_mtu(&self, _: u16) -> io::Result<()> {
            Ok(())
        }

        fn add_address(&self, address: Prefix) -> io::Result<()> {
            let (addresses, _) = &mut *self.0.borrow_mut();
            if !addresses.contains(&address) {
                addresses.push(address);
            }
            Ok(())
        }

        /// Also those in the same IPv4 network that came later.
        fn delete_address(&self, address: Prefix) -> io::Result<()> {
            let (addresses, _) = &mut *self.0.borrow_mut();
            let Some(at) = addresses.iter().position(|&a| a == address) else {
                return Ok(());
            };
            let after = addresses.split_off(at);
            let same = |a: &Prefix| {
                *a == address || a.addr().is_ipv4() && a.network() == address.network()
            };
            addresses.extend(after.into_iter().filter(|a| !same(a)));
            Ok(())
        }

        fn add_route(&self, route: Route) -> io::Result<()> {
            let (_, routes) = &mut *self.0.borrow_mut();
            if !routes.iter().any(|r| r.prefix == route.prefix) {
                routes.push(route);
            }
            Ok(())
        }

        fn delete_route(&self, route: Route) -> io::Result<()> {
            self.0.borrow_mut().1.retain(|r| *r != route);
            Ok(())
        }
    }

    fn wanted(addresses: &[&str], routes: &[(&str, bool)]) -> Wanted {
        Wanted {
            mtu: 1280,
            addresses: addresses.iter().map(|a| a.parse().unwrap()).collect(),
            routes: routes
                .iter()
                .map(|&(prefix, yields)| Route {
                    prefix: prefix.parse().unwrap(),
                    yields,
                })
                .collect(),
        }
    }

    #[test]
    fn device_follows_the_networks() {
        let device = Linux::default();
        let mut current = wanted(&[], &[]);
        for next in [
            wanted(&["fd0a::2/64", "10.1.0.2/24"], &[("192.168.1.0/24", false)]),
            // another network, and the route yields now
            wanted(
                &["fd0a::2/64", "10.1.0.2/24", "10.2.0.2/24"],
                &[("192.168.1.0/24", true)],
            ),
            // another address in the same IPv4 network
            wanted(
                &["fd0a::2/64", "10.1.0.3/24", "10.2.0.2/24"],
                &[("192.168.1.0/24", true), ("192.168.2.0/24", false)],
            ),
            // the first network goes
            wanted(&["10.2.0.2/24"], &[("192.168.2.0/24", false)]),
        ] {
            change_device(&mut current, next.clone(), &device).unwrap();
            assert_eq!(current, next);
            let (addresses, routes) = &*device.0.borrow();
            let has = |a: &Prefix| addresses.contains(a);
            assert!(next.addresses.iter().all(has), "{addresses:?}");
            assert_eq!(addresses.len(), next.addresses.len());
            assert!(next.routes.iter().all(|r| routes.contains(r)), "{routes:?}");
            assert_eq!(routes.len(), next.routes.len());
        }
    }
}
