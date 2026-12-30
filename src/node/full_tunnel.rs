//! The system's default routes through the TUN device of the network
//! their gateways are in (a full tunnel, see
//! `sys::default_route`), while the configuration has some: `0.0.0.0/0` or
//! `::/0` among the routes, its own or the network's that the user
//! accepted. Whoever created the TUN device does that, since the sandboxed
//! node can't, and tells the node which interface its sockets have to use
//! meanwhile, where they have to (see `sys::underlay`): a laptop that moves
//! to another network is noticed within seconds.

use std::{io, time::Duration};

use crate::sys::{
    default_route::{self, Family},
    underlay::{self, Underlay},
};

/// How often to look whether the underlying network is another one, while
/// there's a default route.
pub const CHECK: Duration = Duration::from_secs(2);

/// Tells the node its underlying network's interfaces (in this process,
/// they're set already).
pub type Tell<'a> = &'a dyn Fn(Underlay) -> io::Result<()>;

pub struct FullTunnel {
    /// The first TUN device's name.
    name: String,
    /// The families whose default route is ours, with the name of the TUN
    /// device it goes to.
    current: Vec<(Family, String)>,
    /// Some went with their device (see `leave`): `apply` has to say so.
    left: bool,
    underlay: Underlay,
}

impl FullTunnel {
    /// With the first device's `name`. Sets nothing up yet.
    pub fn new(name: String) -> FullTunnel {
        FullTunnel {
            name,
            current: Vec::new(),
            left: false,
            underlay: Underlay::default(),
        }
    }

    /// Remove the default routes through these devices, which go, or went
    /// already, with these routes. `apply` comes next.
    pub fn leave(&mut self, devices: &[String]) {
        for (family, name) in self
            .current
            .extract_if(.., |(_, name)| devices.contains(name))
        {
            self.left = true;
            if let Err(e) = default_route::delete(&name, family) {
                log::debug!(error:% = e; "can't remove a default route with its device");
            }
        }
    }

    /// Set up what's `wanted` (see `TunDevices::defaults`), once the node has
    /// taken the configuration.
    pub fn apply(&mut self, wanted: Vec<(Family, String)>, tell: Tell) -> io::Result<()> {
        if wanted == self.current && !std::mem::take(&mut self.left) {
            return Ok(());
        }
        let changed = self.change(wanted, tell);
        if self.current.is_empty() {
            // nobody looks for another network anymore (see `check`)
            self.use_underlay(Underlay::default(), tell)?;
            default_route::release();
        }
        changed
    }

    fn change(&mut self, wanted: Vec<(Family, String)>, tell: Tell) -> io::Result<()> {
        // Weft's own packets first: they must never go into the tunnel
        if !wanted.is_empty() {
            self.follow(tell)?;
        }
        // first the old ones: there's only one of each family
        for route in self.current.clone() {
            if !wanted.contains(&route) {
                default_route::delete(&route.1, route.0).map_err(delete_error)?;
                self.current.retain(|r| *r != route);
            }
        }
        for route in &wanted {
            if !self.current.contains(route) {
                default_route::add(&route.1, route.0).map_err(add_error)?;
                self.current.push(route.clone());
            }
        }
        self.current = wanted;
        match self.current.is_empty() {
            true => log::info!("the default route doesn't go through the network anymore"),
            false => {
                let families = self.current.iter().map(|(f, _)| match f {
                    Family::V4 => "IPv4",
                    Family::V6 => "IPv6",
                });
                log::info!(
                    families = families.collect::<Vec<_>>().join(",").as_str();
                    "the default route goes through the network: all traffic but Peerlark's own and \
                     that to local networks"
                );
            }
        }
        Ok(())
    }

    /// See whether the underlying network is another one now, and whether
    /// the route is still there.
    pub fn check(&mut self, tell: Tell) {
        if self.current.is_empty() {
            return;
        }
        if let Err(e) = self.follow(tell) {
            crate::limited!(
                log::Level::Warn,
                error:% = e;
                "can't find the underlying network"
            );
        }
        for (family, name) in &self.current {
            match default_route::keep(name, *family) {
                Ok(false) => {}
                Ok(true) => log::info!("the default route was removed: set up again"),
                Err(e) => crate::limited!(
                    log::Level::Warn,
                    error:% = e;
                    "can't keep the default route through the network"
                ),
            }
        }
    }

    /// How long until `check` should be called again, if at all.
    pub fn next_check(&self) -> Option<Duration> {
        (!self.current.is_empty()).then_some(CHECK)
    }

    fn follow(&mut self, tell: Tell) -> io::Result<()> {
        if !default_route::BINDS {
            return Ok(());
        }
        let underlay = default_route::underlay(&self.name)?.complete();
        self.use_underlay(underlay, tell)
    }

    fn use_underlay(&mut self, underlay: Underlay, tell: Tell) -> io::Result<()> {
        if underlay == self.underlay {
            return Ok(());
        }
        log::debug!(underlay:? = underlay; "Peerlark's own packets go through these interfaces");
        underlay::set(underlay);
        tell(underlay)?;
        self.underlay = underlay;
        Ok(())
    }
}

/// Some of it outlives the TUN device: the rules on Linux, the interface's
/// route on macOS.
impl Drop for FullTunnel {
    fn drop(&mut self) {
        for (family, name) in self.current.drain(..) {
            if let Err(e) = default_route::delete(&name, family) {
                log::warn!(error:% = e; "can't remove the default route through the network");
            }
        }
        default_route::release();
    }
}

fn delete_error(e: io::Error) -> io::Error {
    context("can't remove the default route", e)
}

fn add_error(e: io::Error) -> io::Error {
    match e.kind() {
        io::ErrorKind::AlreadyExists => context(
            "the default route can't go through this network, since it already goes through \
             another one on this machine: only one at a time can have it (peerlark reject)",
            e,
        ),
        _ => context("can't set the default route", e),
    }
}

fn context(what: &str, e: io::Error) -> io::Error {
    io::Error::new(e.kind(), format!("{what}: {e}"))
}
