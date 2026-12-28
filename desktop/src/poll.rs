//! Asks the service for the state every two seconds, on a thread of its own,
//! and tells the window only what's new to it: drawing it takes much longer
//! than asking, above all without a graphics card.

use std::{
    io,
    sync::{
        Arc,
        mpsc::{Receiver, RecvTimeoutError, Sender, channel},
    },
    thread,
    time::Duration,
};

use weft::desktop::{Networks, PeerState, PeerStatus, Request, Response, State, Status};

use crate::{backend::Backend, format};

const REFRESH: Duration = Duration::from_secs(2);

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Polled {
    /// Or why the service doesn't answer.
    Networks(Result<Networks, String>),
    /// Of the selected network. None: it connects or disconnects right now.
    Tunnels(String, Option<Tunnels>),
}

/// What the window shows of a connected network's status, as it shows it:
/// what isn't in here can't change unnoticed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tunnels {
    /// For how long it's connected.
    pub uptime: String,
    pub peers: Vec<Peer>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Peer {
    pub state: PeerState,
    pub name: String,
    pub path: String,
    pub address: String,
    pub traffic: Option<String>,
}

impl Tunnels {
    fn new(status: &Status) -> Tunnels {
        let peer = |peer: &PeerStatus| {
            // the one that's easier to type
            let v4 = peer.addresses.iter().find(|a| a.contains('.'));
            Peer {
                state: peer.state,
                name: peer.name.as_ref().unwrap_or(&peer.address).clone(),
                path: format::path(peer, &status.peers),
                address: v4.unwrap_or(&peer.address).clone(),
                traffic: peer.traffic.as_ref().map(|traffic| {
                    let received = format::bytes(traffic.received_bytes);
                    format!("{received} in, {} out", format::bytes(traffic.sent_bytes))
                }),
            }
        };
        Tunnels {
            uptime: format::duration(status.uptime),
            peers: status.peers.iter().map(peer).collect(),
        }
    }
}

pub struct Poller(Sender<Option<String>>);

impl Poller {
    /// Until it's dropped. The first question is `ask`'s.
    pub fn start(
        backend: Arc<dyn Backend>,
        tell: impl Fn(Polled) + Send + 'static,
    ) -> io::Result<Poller> {
        let (sender, asks) = channel();
        thread::Builder::new()
            .name("poll".into())
            .spawn(move || run(&asks, REFRESH, &*backend, tell))?;
        Ok(Poller(sender))
    }

    /// Ask now, and tell the answers even if they're the same as before.
    pub fn ask(&self, selected: Option<String>) {
        // it only ends with us
        let _ = self.0.send(selected);
    }
}

fn run(
    asks: &Receiver<Option<String>>,
    refresh: Duration,
    backend: &dyn Backend,
    tell: impl Fn(Polled),
) {
    let mut selected = None;
    let (mut last_networks, mut last_tunnels) = (None, None);
    let tell = |now: Polled, last: &mut Option<Polled>| {
        if last.as_ref() != Some(&now) {
            *last = Some(now.clone());
            tell(now);
        }
    };
    loop {
        match asks.recv_timeout(refresh) {
            Ok(ask) => {
                // only the last one of several counts
                selected = asks.try_iter().last().unwrap_or(ask);
                (last_networks, last_tunnels) = (None, None);
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return,
        }
        let networks = networks(backend.request(&Request::Networks));
        let connected = networks
            .iter()
            .flat_map(|n| &n.networks)
            .any(|n| n.state == State::Connected && Some(&n.name) == selected.as_ref());
        tell(Polled::Networks(networks), &mut last_networks);
        if let Some(network) = selected.clone().filter(|_| connected) {
            let request = Request::Status {
                network: network.clone(),
            };
            let status = backend.request(&request).ok().and_then(|r| r.status);
            let tunnels = status.map(|s| Tunnels::new(&s));
            tell(Polled::Tunnels(network, tunnels), &mut last_tunnels);
        }
    }
}

fn networks(answer: io::Result<Response>) -> Result<Networks, String> {
    match answer {
        Ok(Response {
            ok: true,
            networks: Some(networks),
            ..
        }) => Ok(networks),
        Ok(response) => Err(format::sentence(
            response.error.as_deref().unwrap_or("it failed"),
        )),
        Err(e) => Err(format::sentence(&e.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;
    use crate::backend::Demo;

    /// The imitated service, whose status can change.
    struct Fake(Demo, Mutex<Status>, Sender<()>);

    impl Backend for Fake {
        fn request(&self, request: &Request) -> io::Result<Response> {
            if matches!(request, Request::Status { .. }) {
                let _ = self.2.send(());
                return Ok(Response {
                    status: Some(Box::new(self.1.lock().unwrap().clone())),
                    ..Response::ok()
                });
            }
            self.0.request(request)
        }
    }

    #[test]
    fn tells_only_what_is_new() {
        let (polls, polled) = channel();
        let mut status = Status {
            uptime: 125,
            peers: vec![PeerStatus {
                traffic: Some(Default::default()),
                ..serde_json::from_str(r#"{"address": "fd00::1", "state": "up"}"#).unwrap()
            }],
            ..Status::default()
        };
        let set = |status: &mut Status, bytes| {
            status.peers[0].traffic.as_mut().unwrap().received_bytes = bytes;
        };
        set(&mut status, 5_010_000);
        let fake = Arc::new(Fake(Demo::new(true), Mutex::new(status), polls));
        let (asks, asked) = channel();
        let (tell, told) = channel();
        let backend = fake.clone();
        let poller = thread::spawn(move || {
            run(&asked, Duration::from_millis(5), &*backend, |new| {
                let _ = tell.send(new);
            });
        });
        // what it tells until it has asked a few more times
        let new = || {
            polled.try_iter().for_each(drop);
            for _ in 0..4 {
                polled.recv_timeout(Duration::from_secs(10)).unwrap();
            }
            told.try_iter().collect::<Vec<_>>()
        };
        let traffic = |polled: &Polled| match polled {
            Polled::Tunnels(_, Some(t)) => t.peers[0].traffic.clone(),
            _ => None,
        };

        asks.send(Some("home".into())).unwrap();
        let first = new();
        assert!(matches!(
            first[..],
            [Polled::Networks(Ok(_)), Polled::Tunnels(..)]
        ));
        assert_eq!(traffic(&first[1]).unwrap(), "5.0 MB in, 0 B out");
        assert_eq!(new(), []);
        // a difference nobody would see
        {
            let mut status = fake.1.lock().unwrap();
            status.uptime += 20;
            set(&mut status, 5_020_000);
        }
        assert_eq!(new(), []);
        // and one they would
        set(&mut fake.1.lock().unwrap(), 5_120_000);
        let changed = new();
        assert_eq!(changed.len(), 1);
        assert_eq!(traffic(&changed[0]).unwrap(), "5.1 MB in, 0 B out");
        fake.0.networks().networks[1].label = "Office".into();
        assert!(matches!(new()[..], [Polled::Networks(Ok(_))]));
        // the window forgets the tunnels when a network is selected
        asks.send(Some("home".into())).unwrap();
        assert_eq!(new().len(), 2);

        drop(asks);
        poller.join().unwrap();
    }
}
