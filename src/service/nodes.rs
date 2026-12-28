//! Which node a network runs in: with the others in one (`Runner` knows it
//! as `networks::TOGETHER`), so that they share a TUN device and the DNS
//! resolver, and names of all of them resolve. Those that can't be in one
//! with the others (a CA without networks of its own, or settings for the
//! whole node) run in nodes of their own, and so do those started
//! elsewhere, e.g. with `systemctl start peerlark@<name>`.

use std::{collections::HashMap, io};

use zeroize::Zeroizing;

use super::{
    api::State,
    runner::{Run, Runner},
};
use crate::node::{
    api::{self as node_api, Request, Response},
    config::Config,
    files,
    networks::{self, TOGETHER},
};

pub struct Nodes {
    runner: Runner,
}

impl Nodes {
    /// Starts the networks that were connected before, where the system
    /// doesn't.
    pub fn new(runner: Runner) -> Nodes {
        let nodes = Nodes { runner };
        for network in nodes.runner.to_start() {
            if let Err(e) = nodes.connect(&network) {
                log::error!(network = network.as_str(), error:% = e; "can't start");
            }
        }
        nodes
    }

    pub fn states(&self, networks: &[String]) -> io::Result<HashMap<String, Run>> {
        let mut asked = networks.to_vec();
        asked.push(TOGETHER.into());
        let mut states = self.runner.states(&asked)?;
        let together = states.remove(TOGETHER).unwrap_or_default();
        // (a list that can't be read connects nothing, but the app still
        // shows the networks)
        for network in listed() {
            let own = states.get(&network);
            if own.is_none_or(|run| run.state == State::Stopped) && networks.contains(&network) {
                states.insert(network, together.clone());
            }
        }
        Ok(states)
    }

    fn state(&self, network: &str) -> io::Result<State> {
        let states = self.runner.states(&[network.to_owned()])?;
        Ok(states.get(network).map(|run| run.state).unwrap_or_default())
    }

    /// Now, and when the computer starts.
    pub fn connect(&self, network: &str) -> io::Result<()> {
        // in a node of its own already
        if self.state(network)? != State::Stopped {
            return self.runner.connect(network);
        }
        let running = self.state(TOGETHER)? != State::Stopped;
        // without that node, those in the list aren't connected, and stay so
        let before = if running { listed() } else { Vec::new() };
        if before.iter().any(|n| n == network) {
            return self.runner.connect(TOGETHER);
        }
        let wanted: Vec<String> = before.iter().cloned().chain([network.into()]).collect();
        // interrupted while it was renewed? It isn't running, so nobody else
        // does this now
        if let Ok(config) = networks::config(network).map(|path| Config::load(&path))
            && let Ok(config) = config
        {
            config.finish_renewal();
        }
        let mut config = together(&wanted);
        if config.is_err() && !before.is_empty() {
            // the node may be storing a new certificate and its key just now
            std::thread::sleep(std::time::Duration::from_millis(500));
            config = together(&wanted);
        }
        let config = match config {
            Ok(config) => config,
            Err(reason) => {
                if !before.is_empty() {
                    log::info!(
                        network = network, reason = reason.as_str();
                        "it can't be in one node with the others: it gets its own"
                    );
                }
                return self.runner.connect(network);
            }
        };
        // enabled, maybe: it would start twice with the computer
        self.runner.disconnect(network)?;
        networks::write_together(&wanted)?;
        if !running {
            return self.runner.connect(TOGETHER);
        }
        let restart = together(&before).is_ok_and(|before| !config.comes_by_reload(&before));
        self.apply(restart)
    }

    /// Returns when it's disconnected.
    pub fn disconnect(&self, network: &str) -> io::Result<()> {
        self.runner.disconnect(network)?;
        let mut left = listed();
        if !left.iter().any(|n| n == network) {
            return Ok(());
        }
        left.retain(|n| n != network);
        if left.is_empty() {
            // first: if that fails, the network is still connected
            self.runner.disconnect(TOGETHER)?;
            return networks::write_together(&left);
        }
        networks::write_together(&left)?;
        match self.state(TOGETHER)? {
            State::Stopped => Ok(()),
            _ => self.apply(false),
        }
    }

    /// Have the running node take the new list: by a reload, which leaves
    /// the other networks' tunnels alone, or else by a restart (also if it
    /// can't answer yet, or waits for a certificate).
    fn apply(&self, restart: bool) -> io::Result<()> {
        if !restart {
            match request(&networks::local_api(TOGETHER), &Request::Reload) {
                Ok(_) => return Ok(()),
                Err(e) => log::info!(error:% = e; "no reload: starting the node again"),
            }
        }
        self.runner.disconnect(TOGETHER)?;
        self.runner.connect(TOGETHER)
    }

    /// The end of the log of the network's node.
    pub fn log(&self, network: &str) -> io::Result<String> {
        match networks::runs_together(network) {
            true => self.runner.log(TOGETHER),
            false => self.runner.log(network),
        }
    }

    pub fn stop(&self) {
        self.runner.stop();
    }
}

/// The networks together in one node, whether it runs or not.
fn listed() -> Vec<String> {
    networks::together().unwrap_or_else(|e| {
        log::error!(error:% = e; "can't tell which networks were connected");
        Vec::new()
    })
}

/// The configuration for these networks in one node, or why they can't be in
/// one. A network that's just waiting for a new certificate can.
fn together(names: &[String]) -> Result<Config, String> {
    let read = |name: &String| {
        let text = networks::config(name).and_then(|path| files::read_secret(&path));
        Ok((name.clone(), text.map_err(|e| e.to_string())?))
    };
    let texts: Vec<(String, Zeroizing<String>)> =
        names.iter().map(read).collect::<Result<_, String>>()?;
    let mut config = Config::parse(&networks::together_text(&texts)?)?;
    config.set_system_dns(None);
    config
        .read_files(files::read_secret)
        .map_err(|e| e.to_string())?;
    let now = crate::node::now();
    let apart = config.aside.iter().find(|aside| {
        let network = aside.enrolled.bundle.bundle().network.as_ref();
        network.is_some_and(|n| n.certificate.tbs().not_after > now)
    });
    if let Some(aside) = apart {
        return Err(aside.reason.clone());
    }
    if !crate::node::must_wait(&config) {
        crate::node::instance::inspect(&config).map_err(|e| e.to_string())?;
    }
    Ok(config)
}

/// Ask the network's node; which one it's in, of several, is up to `request`
/// (it gets the name to use, if any).
pub fn ask(network: &str, make: impl FnOnce(Option<String>) -> Request) -> io::Result<Response> {
    request_node(network, make).and_then(ok)
}

/// `ask`, but an error in the answer is still an answer.
pub fn request_node(
    network: &str,
    make: impl FnOnce(Option<String>) -> Request,
) -> io::Result<Response> {
    let shared = networks::runs_together(network);
    let api = match shared {
        true => networks::local_api(TOGETHER),
        false => super::network::local_api(network)?,
    };
    let mut answer = node_api::request(&api, &make(shared.then(|| network.to_owned())))?;
    if shared && let Some(status) = answer.status.take() {
        match status.of_network(network) {
            Ok(status) => answer.status = Some(Box::new(status)),
            Err(reason) => return Err(io::Error::other(reason)),
        }
    }
    Ok(answer)
}

fn request(api: &str, request: &Request) -> io::Result<Response> {
    node_api::request(api, request).and_then(ok)
}

fn ok(answer: Response) -> io::Result<Response> {
    match answer.ok {
        true => Ok(answer),
        false => Err(io::Error::other(answer.error.unwrap_or_default())),
    }
}
