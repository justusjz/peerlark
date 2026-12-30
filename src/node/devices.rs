//! The TUN devices we create, one for each of the node's networks: so that
//! the system chooses our address in the right network for every packet,
//! as it does for any network it's connected to. (Android has room for one
//! device only, see `dataplane::translate`.) Whoever creates them, us or the
//! privileged parent (see `privsep`), also changes them on a reload, once
//! the node took the new configuration.
//!
//! The first device is always the first network's, also when that's another
//! one after a reload: it has the name of the configuration's top
//! (`tun_name`), and the DNS resolver's addresses go there. The others come
//! and go with their networks, which are told apart by their names.

use std::{io, net::IpAddr};

use super::{config::Config, invalid, network_of};
use crate::{
    controlplane::control::NetworkSettings,
    dataplane::tun::MAX_DEVICES,
    sys::{
        self,
        default_route::Family,
        tun::{Created, Route},
    },
    util::prefix::Prefix,
};

/// What a configuration wants of the devices.
#[derive(Clone, Debug)]
pub struct Wanted {
    /// One for each network, in their order.
    devices: Vec<WantedDevice>,
    /// The families with a default route (see `full_tunnel`), and the
    /// network it goes through.
    defaults: Vec<(Family, usize)>,
}

#[derive(Clone, Debug)]
struct WantedDevice {
    /// Its network's; none for the first one.
    network: Option<String>,
    /// The interface's, unless it's left to the system.
    name: Option<String>,
    settings: Settings,
}

/// What a reload may change about a device.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Settings {
    mtu: u16,
    /// Ours in its network, as the certificate has them.
    addresses: Vec<Prefix>,
    /// The networks routed to it, but the addresses'.
    routes: Vec<Route>,
}

impl Wanted {
    /// With the configuration's `networks` loaded.
    pub fn of(config: &Config, networks: &[NetworkSettings]) -> Wanted {
        // (`load_networks` made sure that all gateways are in one)
        let via = |gateways: &[std::net::Ipv6Addr]| {
            let first = gateways.first().map(|g| IpAddr::V6(*g).to_canonical());
            first.and_then(|g| network_of(networks, g)).unwrap_or(0)
        };
        let first_name = config.tun_name.as_deref();
        let devices = config.all_networks().zip(networks).enumerate();
        let devices = devices.map(|(at, (own, network))| WantedDevice {
            network: network.name.clone().filter(|_| at > 0),
            name: match at {
                0 => first_name.map(str::to_owned),
                _ => own.tun_name.clone().or_else(|| {
                    let network = network.name.as_deref().unwrap_or_default();
                    default_name(first_name, network)
                }),
            },
            settings: Settings {
                mtu: config.mtu,
                addresses: network.identity.certificate.tbs().addresses.clone(),
                routes: config.device_routes(|route| via(&route.via) == at),
            },
        });
        let defaults = config.routes.iter().filter(|r| r.prefix.len() == 0);
        Wanted {
            devices: devices.collect(),
            defaults: defaults
                .map(|r| (Family::of(r.prefix.addr()), via(&r.via)))
                .collect(),
        }
    }

    /// Our addresses in each network.
    pub fn addresses(&self) -> Vec<Vec<Prefix>> {
        let addresses = self.devices.iter().map(|d| &d.settings.addresses);
        addresses.cloned().collect()
    }

    /// Create the devices, with `queues` queues each.
    pub fn create(&self, queues: usize) -> io::Result<Vec<Created>> {
        let create = |d: &WantedDevice| {
            let Settings {
                mtu,
                addresses,
                routes,
            } = &d.settings;
            sys::tun::create(d.name.as_deref(), addresses, routes, *mtu, queues)
                .map_err(|e| d.context(e))
        };
        self.devices.iter().map(create).collect()
    }
}

impl WantedDevice {
    fn context(&self, e: io::Error) -> io::Error {
        match &self.network {
            Some(network) => io::Error::new(e.kind(), format!("network {network}: {e}")),
            None => e,
        }
    }
}

/// The name of a further network's device if the configuration has none: on
/// Windows, where the system doesn't choose any, the first device's and the
/// network's.
fn default_name(first: Option<&str>, network: &str) -> Option<String> {
    if !cfg!(windows) {
        return None;
    }
    // what Windows takes in an interface's name
    let network = network.chars().map(|c| match c {
        '\\' | '/' | ':' | '*' | '?' | '"' | '<' | '>' | '|' => '_',
        c => c,
    });
    let name = format!("{} ", first.unwrap_or("weft"));
    // (the longest name it takes, in UTF-16)
    let mut left = 127usize.saturating_sub(name.encode_utf16().count());
    let network = network.take_while(|c| {
        let fits = c.len_utf16() <= left;
        left = left.saturating_sub(c.len_utf16());
        fits
    });
    Some(name + &network.collect::<String>())
}

/// The system's firewall around the devices, as the configuration says (see
/// `sys::firewall`; only Windows has one in the way).
struct Firewalls {
    port: u16,
    bypass: bool,
    category: Option<sys::firewall::Category>,
}

impl Firewalls {
    fn open(&self, name: &str) -> io::Result<sys::firewall::Firewall> {
        sys::firewall::open(self.port, name, self.bypass, self.category)
            .map_err(|e| io::Error::new(e.kind(), format!("can't set up the firewall: {e}")))
    }
}

/// The devices as they are.
pub struct TunDevices {
    devices: Vec<TunDevice>,
    /// Of each device.
    queues: usize,
    firewalls: Firewalls,
}

struct TunDevice {
    /// What the node calls it (see `dataplane::tun::Devices`).
    number: u8,
    network: Option<String>,
    /// The interface's.
    name: String,
    current: Settings,
    // before the queues, which may take the device with them
    _firewall: sys::firewall::Firewall,
    /// Held for as long as the device is to be there, if the node is another
    /// process.
    _queues: Vec<sys::tun::Device>,
}

/// A reload's changes, until the node took the configuration.
pub struct Change {
    wanted: Wanted,
    /// The device of each network, by its number.
    numbers: Vec<u8>,
    /// The new devices' numbers and names.
    new: Vec<(u8, String)>,
}

impl Change {
    pub fn numbers(&self) -> &[u8] {
        &self.numbers
    }
}

impl TunDevices {
    /// The devices that `wanted.create` created, by their names, for a node
    /// with this UDP port, and their queues, if the node has copies.
    pub fn new(
        config: &Config,
        wanted: Wanted,
        names: Vec<String>,
        queues: Vec<Vec<sys::tun::Device>>,
        port: u16,
    ) -> io::Result<TunDevices> {
        use super::config::NetworkCategory;
        use sys::firewall::Category;
        let firewalls = Firewalls {
            port,
            bypass: config.windows_firewall_bypass,
            category: match config.windows_network_category {
                NetworkCategory::Private => Some(Category::Private),
                NetworkCategory::Public => Some(Category::Public),
                NetworkCategory::Unset => None,
            },
        };
        let queues = queues.into_iter().chain(std::iter::repeat_with(Vec::new));
        let devices = wanted.devices.into_iter().zip(names).zip(queues);
        let devices = devices
            .enumerate()
            .map(|(number, ((wanted, name), queues))| {
                Ok(TunDevice {
                    number: number as u8,
                    network: wanted.network,
                    _firewall: firewalls.open(&name)?,
                    name,
                    current: wanted.settings,
                    _queues: queues,
                })
            })
            .collect::<io::Result<_>>()?;
        Ok(TunDevices {
            devices,
            queues: config.tun_queues,
            firewalls,
        })
    }

    /// The first device's name.
    pub fn first_name(&self) -> String {
        self.devices[0].name.clone()
    }

    fn name(&self, number: u8) -> &str {
        let device = self.devices.iter().find(|d| d.number == number);
        &device.unwrap_or(&self.devices[0]).name
    }

    /// The families with a default route, each with its device's name.
    pub fn defaults(&self, wanted: &Wanted) -> Vec<(Family, String)> {
        let numbers = assign(&self.known(), wanted).unwrap_or_default();
        let name = |network: usize| self.name(numbers.get(network).copied().unwrap_or(0));
        let families = Family::ALL.into_iter();
        let default = |family| wanted.defaults.iter().find(|(f, _)| *f == family);
        families
            .filter_map(default)
            .map(|&(family, network)| (family, name(network).to_owned()))
            .collect()
    }

    fn known(&self) -> Vec<(u8, Option<&str>)> {
        let devices = self.devices.iter();
        devices.map(|d| (d.number, d.network.as_deref())).collect()
    }

    /// Before the node takes a new configuration: what it changes, and the
    /// devices it needs that aren't there yet, by their numbers. They get
    /// their addresses and routes with `apply`; dropping them undoes
    /// everything.
    pub fn prepare(&self, wanted: Wanted) -> io::Result<(Change, Vec<(u8, Created)>)> {
        let numbers = assign(&self.known(), &wanted)?;
        let mut created = Vec::new();
        for (&number, device) in numbers.iter().zip(&wanted.devices) {
            if self.devices.iter().any(|d| d.number == number) {
                continue;
            }
            let name = device.name.as_deref();
            let mtu = device.settings.mtu;
            let new = sys::tun::create(name, &[], &[], mtu, self.queues);
            created.push((number, new.map_err(|e| device.context(e))?));
        }
        let change = Change {
            wanted,
            numbers,
            new: created.iter().map(|(n, c)| (*n, c.name.clone())).collect(),
        };
        Ok((change, created))
    }

    /// The names of the devices that go with `change`.
    pub fn leaving(&self, change: &Change) -> Vec<String> {
        let leaving = |d: &&TunDevice| !change.numbers.contains(&d.number);
        let leaving = self.devices.iter().filter(leaving);
        leaving.map(|d| d.name.clone()).collect()
    }

    /// Once the node took the configuration (and uses none of the devices
    /// anymore that go): remove those, and set each device's MTU, addresses
    /// and routes where they changed. `queues` are the new devices', if the
    /// node has copies.
    pub fn apply(
        &mut self,
        change: Change,
        mut queues: Vec<(u8, Vec<sys::tun::Device>)>,
    ) -> io::Result<()> {
        let Change {
            wanted,
            numbers,
            new,
        } = change;
        self.devices.retain(|d| numbers.contains(&d.number));
        for (number, name) in new {
            let at = numbers.iter().position(|&n| n == number);
            let at = at.ok_or_else(|| invalid("a new device without a network"))?;
            let device = &wanted.devices[at];
            let own = queues.iter().position(|(n, _)| *n == number);
            log::info!(
                tun = name.as_str(), network = device.network.as_deref().unwrap_or_default();
                "a TUN device for this network"
            );
            self.devices.push(TunDevice {
                number,
                network: device.network.clone(),
                _firewall: self.firewalls.open(&name)?,
                name,
                current: Settings {
                    mtu: device.settings.mtu,
                    addresses: Vec::new(),
                    routes: Vec::new(),
                },
                _queues: own.map(|at| queues.swap_remove(at).1).unwrap_or_default(),
            });
        }
        // in the devices' order
        let mut settings: Vec<Settings> = Vec::new();
        for device in &mut self.devices {
            let at = numbers.iter().position(|&n| n == device.number);
            let at = at.ok_or_else(|| invalid("a device without a network"))?;
            device.network.clone_from(&wanted.devices[at].network);
            settings.push(wanted.devices[at].settings.clone());
        }
        let current: Vec<Settings> = self.devices.iter().map(|d| d.current.clone()).collect();
        // what moves to another device first goes from its old one: not
        // every system can have it twice
        for (at, device) in self.devices.iter_mut().enumerate() {
            let staying = without_moving(&current[at], &settings, at);
            change_device(&mut device.current, staying, &System(&device.name))?;
        }
        for (device, settings) in self.devices.iter_mut().zip(settings) {
            change_device(&mut device.current, settings, &System(&device.name))?;
        }
        Ok(())
    }
}

/// Which device each network gets, by its number: the first network the
/// first one, the others those they have by their names already, or else a
/// free one. `known` are the devices there are, with their networks.
fn assign(known: &[(u8, Option<&str>)], wanted: &Wanted) -> io::Result<Vec<u8>> {
    let mut used: Vec<u8> = known.iter().map(|&(number, _)| number).collect();
    let devices = wanted.devices.iter().enumerate();
    devices
        .map(|(at, device)| {
            if at == 0 {
                return Ok(0);
            }
            let name = device.network.as_deref();
            let has = known.iter().find(|&&(n, network)| n > 0 && network == name);
            if let Some(&(number, _)) = has {
                return Ok(number);
            }
            let free = (1..MAX_DEVICES as u8).find(|n| !used.contains(n));
            let free = free.ok_or_else(|| invalid("too many TUN devices"))?;
            used.push(free);
            Ok(free)
        })
        .collect()
}

/// `current`, a device's at `at`, but what goes to another one, by all
/// devices' new `settings`.
fn without_moving(current: &Settings, settings: &[Settings], at: usize) -> Settings {
    let stays = |has: &dyn Fn(&Settings) -> bool| {
        let mut others = settings.iter().enumerate().filter(|&(i, _)| i != at);
        has(&settings[at]) || !others.any(|(_, s)| has(s))
    };
    let mut staying = current.clone();
    staying
        .addresses
        .retain(|a| stays(&|s| s.addresses.iter().any(|b| b.addr() == a.addr())));
    staying
        .routes
        .retain(|r| stays(&|s| s.routes.iter().any(|q| q.prefix == r.prefix)));
    staying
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
fn change_device(current: &mut Settings, wanted: Settings, device: &impl Device) -> io::Result<()> {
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

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use super::*;

    fn device(network: Option<&str>, settings: Settings) -> WantedDevice {
        WantedDevice {
            network: network.map(str::to_owned),
            name: None,
            settings,
        }
    }

    /// Every network gets its addresses and the routes through its gateways,
    /// and the default route goes to the right one.
    // (what it uses of `instance::tests` is only there on Linux)
    #[cfg(target_os = "linux")]
    #[test]
    fn routes_go_to_their_gateways_network() {
        let extra = [
            ("10.0.0.0/8", "fd0a::9"),
            ("192.168.1.0/24", "fd0b::9"),
            ("::/0", "fd0b::9"),
        ]
        .map(|(prefix, via)| format!("[[routes]]\nprefix = \"{prefix}\"\nvia = \"{via}\"\n"))
        .concat();
        let config = crate::node::instance::tests::two_networks("fd0b::/64", &extra);
        let networks = super::super::load_networks(&config).unwrap();
        let mut wanted = Wanted::of(&config, &networks);
        let of = |i: usize| wanted.devices[i].settings.clone();
        let with_mtu = |settings: Settings| Settings {
            mtu: config.mtu,
            ..settings
        };
        assert_eq!(
            of(0),
            with_mtu(settings(&["fd0a::2/64"], &[("10.0.0.0/8", false)]))
        );
        assert_eq!(
            of(1),
            with_mtu(settings(&["fd0b::2/64"], &[("192.168.1.0/24", false)]))
        );
        assert_eq!(wanted.devices[0].network, None);
        assert_eq!(wanted.devices[1].network.as_deref(), Some("work"));
        assert_eq!(wanted.defaults, [(Family::V6, 1)]);
        // where its device is, and when its network goes
        let names = vec!["weft0".into(), "weft1".into()];
        let mut devices =
            TunDevices::new(&config, wanted.clone(), names, Vec::new(), 4242).unwrap();
        assert_eq!(devices.defaults(&wanted), [(Family::V6, "weft1".into())]);
        let (change, created) = devices.prepare(wanted.clone()).unwrap();
        assert_eq!(change.numbers(), [0, 1]);
        assert!(created.is_empty() && devices.leaving(&change).is_empty());
        // (nothing to change: no system calls)
        devices.apply(change, Vec::new()).unwrap();
        wanted.devices.pop();
        wanted.defaults.clear();
        let (change, _) = devices.prepare(wanted.clone()).unwrap();
        assert_eq!(devices.leaving(&change), ["weft1"]);
        devices.apply(change, Vec::new()).unwrap();
        assert!(devices.defaults(&wanted).is_empty());
        assert_eq!(devices.known().len(), 1);
    }

    /// The first device stays the first network's, the others follow their
    /// networks' names.
    #[test]
    fn networks_keep_their_devices() {
        let networks = |names: &[Option<&str>]| Wanted {
            devices: names
                .iter()
                .map(|n| device(*n, settings(&[], &[])))
                .collect(),
            defaults: Vec::new(),
        };
        let numbers = |known: &[(u8, Option<&str>)], names: &[Option<&str>]| {
            assign(known, &networks(names)).unwrap()
        };
        let (a, b, c) = (Some("a"), Some("b"), Some("c"));
        assert_eq!(numbers(&[(0, None)], &[None]), [0]);
        assert_eq!(numbers(&[(0, None)], &[None, a, b]), [0, 1, 2]);
        let known = [(0, None), (1, a), (2, b)];
        assert_eq!(numbers(&known, &[None, b, a]), [0, 2, 1]);
        // the freed number only once its device is gone
        assert_eq!(numbers(&known, &[None, b, c]), [0, 2, 3]);
        assert_eq!(numbers(&[(0, None), (2, b)], &[None, b, c]), [0, 2, 1]);
        // the first network goes: the next one gets its device
        assert_eq!(numbers(&known, &[None, b]), [0, 2]);
    }

    /// What goes to another device leaves its old one first.
    #[test]
    fn addresses_and_routes_move() {
        let (home, work) = ("10.1.0.2/24", "10.2.0.2/24");
        let (lan, lab) = (("192.168.1.0/24", false), ("192.168.2.0/24", false));
        let current = settings(&[home, "fd0a::2/64"], &[lan, lab]);
        let new = [settings(&[work], &[lab]), settings(&[home], &[lan])];
        assert_eq!(
            without_moving(&current, &new, 0),
            settings(&["fd0a::2/64"], &[lab])
        );
        // and what just goes, or stays, is `change_device`'s
        let alone = [new[0].clone()];
        assert_eq!(without_moving(&current, &alone, 0), current);
    }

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

    fn settings(addresses: &[&str], routes: &[(&str, bool)]) -> Settings {
        Settings {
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
        let mut current = settings(&[], &[]);
        for next in [
            settings(&["fd0a::2/64", "10.1.0.2/24"], &[("192.168.1.0/24", false)]),
            // another network, and the route yields now
            settings(
                &["fd0a::2/64", "10.1.0.2/24", "10.2.0.2/24"],
                &[("192.168.1.0/24", true)],
            ),
            // another address in the same IPv4 network
            settings(
                &["fd0a::2/64", "10.1.0.3/24", "10.2.0.2/24"],
                &[("192.168.1.0/24", true), ("192.168.2.0/24", false)],
            ),
            // the first network goes
            settings(&["10.2.0.2/24"], &[("192.168.2.0/24", false)]),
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
