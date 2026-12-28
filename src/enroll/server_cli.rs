//! The command line of the enrollment protocol's reference server,
//! `peerlark-server` (the feature `server`).

use std::{
    io,
    net::SocketAddr,
    path::{Path, PathBuf},
};

use clap::{
    ArgAction, Args, Command, CommandFactory, FromArgMatches, Parser, Subcommand,
    builder::FalseyValueParser,
};

use crate::{
    enroll::{
        lighthouse,
        passkeys::SHOWN_ID,
        reference::{self, AdminRequest, DEFAULT_ADMIN},
    },
    node::{cli::parse_duration, files},
    util::text::{for_terminal, safe_println},
};

/// Where a server replica keeps its database and files by default: in the
/// last of these that exists, which may be a volume of a container's from
/// before the rename to Peerlark, or else in the first.
#[cfg(not(windows))]
const STATE: &[&str] = &["/var/lib/peerlark-server", "/var/lib/weft-server"];
#[cfg(windows)]
const STATE: &[&str] = &[
    r"C:\ProgramData\Peerlark-Server",
    r"C:\ProgramData\weft-server",
];

fn default_state(state: &[&str]) -> PathBuf {
    // on Windows, any user may have created the other one
    let ours = |dir: &Path| dir.is_dir() && crate::node::networks::may_be_ours(dir);
    let existing = state.iter().rev().find(|dir| ours(Path::new(dir)));
    existing.unwrap_or(&state[0]).into()
}

/// The options' environment variables were `WEFT_SERVER_...`: those still
/// count, each where the new one isn't set.
fn with_old_names(command: Command, is_set: impl Fn(&str) -> bool + Copy) -> Command {
    command.mut_subcommands(|command| {
        command.mut_args(|arg| {
            let new = arg.get_env().and_then(|name| name.to_str());
            let old = new
                .filter(|new| !is_set(new))
                .and_then(|new| new.strip_prefix("PEERLARK_"))
                .map(|name| format!("WEFT_{name}"))
                .filter(|old| is_set(old));
            match old {
                Some(old) => arg.env(old),
                None => arg,
            }
        })
    })
}

#[derive(Parser)]
#[command(
    name = "peerlark-server",
    about = "Peerlark's enrollment server, with its web interface and a lighthouse",
    version
)]
struct Cli {
    #[command(subcommand)]
    command: ServerCommand,
}

#[derive(Args)]
struct AdminArgs {
    /// The server's admin socket (named pipe on Windows), as given to
    /// peerlark-server run
    #[arg(long, env = "PEERLARK_SERVER_ADMIN", default_value = DEFAULT_ADMIN, global = true)]
    admin: String,
}

impl AdminArgs {
    fn admin(&self) -> io::Result<String> {
        Ok(self.admin.clone())
    }
}

/// Where a replica keeps its database and files.
#[derive(Args)]
struct StoreArgs {
    /// This replica's own directory: the database (unless --database), its
    /// lighthouse's files and its ID
    #[arg(long, env = "PEERLARK_SERVER_STATE", default_value_os_t = default_state(STATE))]
    state: PathBuf,
    /// The database (SQLite); default: server.db in --state
    #[arg(long, env = "PEERLARK_SERVER_DATABASE")]
    database: Option<PathBuf>,
    /// A file with the secret that encrypts the CA key in the database
    /// (its first line), e.g. mounted into the container
    #[arg(long, env = "PEERLARK_SERVER_SECRET_FILE")]
    secret_file: PathBuf,
}

/// The replica's lighthouse.
#[derive(Args)]
struct LighthouseArgs {
    /// Run a lighthouse of this replica's own
    #[arg(long, env = "PEERLARK_SERVER_LIGHTHOUSE", value_parser = FalseyValueParser::new())]
    lighthouse: bool,
    /// Where devices reach it, e.g. lh1.example.com:4242 (every device gets
    /// every replica's)
    #[arg(
        long,
        env = "PEERLARK_SERVER_LIGHTHOUSE_ENDPOINT",
        required_if_eq("lighthouse", "true")
    )]
    lighthouse_endpoint: Option<String>,
    /// The UDP address and port it listens on
    #[arg(
        long,
        env = "PEERLARK_SERVER_LIGHTHOUSE_LISTEN",
        default_value = "[::]:4242"
    )]
    lighthouse_listen: SocketAddr,
    /// The URL devices whose network blocks UDP reach it at instead, through
    /// a reverse proxy, e.g. wss://lh1.example.com/relay
    #[arg(
        long,
        env = "PEERLARK_SERVER_LIGHTHOUSE_WEBSOCKET_URL",
        requires = "lighthouse_websocket_listen"
    )]
    lighthouse_websocket_url: Option<String>,
    /// The TCP address and port it takes these connections on, as plain
    /// HTTP from the reverse proxy, e.g. 127.0.0.1:8081
    #[arg(
        long,
        env = "PEERLARK_SERVER_LIGHTHOUSE_WEBSOCKET_LISTEN",
        requires = "lighthouse_websocket_url"
    )]
    lighthouse_websocket_listen: Option<SocketAddr>,
    /// Also relay for the devices
    #[arg(long, env = "PEERLARK_SERVER_LIGHTHOUSE_RELAY", value_parser = FalseyValueParser::new())]
    lighthouse_relay: bool,
    /// Its memory locked, as a node's lock_memory
    #[arg(long, env = "PEERLARK_SERVER_LIGHTHOUSE_LOCK_MEMORY", default_value_t = true, action = ArgAction::Set)]
    lighthouse_lock_memory: bool,
    /// Its local API (each node on a machine needs its own)
    #[arg(long, env = "PEERLARK_SERVER_LIGHTHOUSE_LOCAL_API", default_value = lighthouse::DEFAULT_LOCAL_API)]
    lighthouse_local_api: String,
}

#[derive(Subcommand)]
enum ServerCommand {
    /// Run the reference server (a replica of it)
    Run {
        #[command(flatten)]
        store: StoreArgs,
        /// The TCP address and port for HTTP(S)
        #[arg(long, env = "PEERLARK_SERVER_LISTEN", default_value = "[::]:8080")]
        listen: SocketAddr,
        /// The TLS certificate chain (PEM), e.g. from Let's Encrypt; without
        /// it, plain HTTP behind a reverse proxy that does TLS
        #[arg(long, env = "PEERLARK_SERVER_TLS_CERTIFICATE", requires = "tls_key")]
        tls_certificate: Option<PathBuf>,
        /// The TLS certificate's key (PEM)
        #[arg(long, env = "PEERLARK_SERVER_TLS_KEY", requires = "tls_certificate")]
        tls_key: Option<PathBuf>,
        /// Take the client's address from X-Forwarded-For (only behind a
        /// reverse proxy that sets it), for the audit log and the
        /// per-address limits. Listen only where the proxy alone reaches
        /// the server (e.g. 127.0.0.1:8080): anyone else could claim any
        /// address
        #[arg(long, env = "PEERLARK_SERVER_FORWARDED", value_parser = FalseyValueParser::new())]
        forwarded: bool,
        /// The admin socket (named pipe on Windows), for peerlark-server code,
        /// devices, ...
        #[arg(long, env = "PEERLARK_SERVER_ADMIN", default_value = DEFAULT_ADMIN)]
        admin: String,
        /// The server's URL, as devices and browsers reach it (e.g.
        /// https://vpn.example.org): in invites and sign-in links. Without
        /// it, setting the network up in the web interface asks for it
        #[arg(long, env = "PEERLARK_SERVER_URL")]
        url: Option<String>,
        #[command(flatten)]
        lighthouse: Box<LighthouseArgs>,
    },
    /// Take a configuration file of the old form (server.toml) into a new
    /// database
    Import {
        #[command(flatten)]
        store: StoreArgs,
        /// The configuration file
        #[arg(long)]
        config: PathBuf,
    },
    /// Create an enrollment code: prints an invite with it
    Code {
        #[command(flatten)]
        server: AdminArgs,
        /// The device's name
        #[arg(long)]
        name: String,
        /// Comma-separated groups
        #[arg(long, value_delimiter = ',')]
        groups: Vec<String>,
        /// Fixed addresses (comma-separated, with prefix lengths); default:
        /// allocated
        #[arg(long, value_delimiter = ',')]
        addresses: Vec<String>,
        /// How long the code can be used, e.g. 1d
        #[arg(long, default_value = "7d", value_parser = parse_duration)]
        valid_for: u64,
        /// The device is a machine: this server manages its firewall rules
        /// and the networks it serves. Whoever enrolls it has to agree, and
        /// it stays one until it's enrolled again
        #[arg(long)]
        machine: bool,
    },
    /// Print the invite without a code, for users who sign in (with
    /// [oidc]): the same for everyone
    Invite {
        #[command(flatten)]
        server: AdminArgs,
    },
    /// List the devices
    Devices {
        #[command(flatten)]
        server: AdminArgs,
    },
    /// Remove a device, by name or ID: its keys go on every other device's
    /// blocklist
    Remove {
        #[command(flatten)]
        server: AdminArgs,
        device: String,
    },
    /// Print a link that signs you in to the web interface: valid once,
    /// for 15 minutes
    Login {
        #[command(flatten)]
        server: AdminArgs,
        /// Who you are, for the audit log
        #[arg(long)]
        name: String,
    },
    /// End sessions of the web interface, and the sign-in links nobody
    /// used yet: of one name, or of everyone. Passkeys stay (see
    /// passkeys remove)
    Logout {
        #[command(flatten)]
        server: AdminArgs,
        /// Whose, as given to peerlark-server login
        #[arg(long, required_unless_present = "all", conflicts_with = "all")]
        name: Option<String>,
        /// Everyone's
        #[arg(long)]
        all: bool,
    },
    /// List the passkeys admins sign in to the web interface with, or
    /// remove some
    Passkeys {
        #[command(flatten)]
        server: AdminArgs,
        #[command(subcommand)]
        command: Option<PasskeysCommand>,
    },
    /// Restrict the CA to the network's address ranges, for a network from
    /// before new ones were from the start: devices then refuse its
    /// certificates for other addresses. Not to be undone: devices take a CA
    /// that may sign for more only when they enroll again
    RestrictCa {
        #[command(flatten)]
        server: AdminArgs,
    },
    /// Print the audit log's last entries
    Audit {
        #[command(flatten)]
        server: AdminArgs,
        /// How many
        #[arg(long, default_value_t = 100)]
        last: usize,
    },
    /// The replica's own lighthouse, a node like `peerlark run`: started by
    /// `run` (see enroll::lighthouse), not by hand
    #[command(hide = true)]
    Lighthouse {
        #[arg(long)]
        config: PathBuf,
    },
    /// The lighthouse node's sandboxed process, which it starts as
    /// `peerlark run` starts `peerlark node`: not for starting by hand
    #[command(hide = true)]
    Node,
}

#[derive(Subcommand)]
enum PasskeysCommand {
    /// Remove passkeys, and end the sessions of whose they were (sign-in
    /// links keep working)
    Remove {
        /// Their labels, or IDs (or the start of them, as listed)
        #[arg(required_unless_present = "all", conflicts_with = "all")]
        passkeys: Vec<String>,
        /// Every admin's
        #[arg(long)]
        all: bool,
    },
}

/// Run the command line of `peerlark-server`.
pub fn main() -> io::Result<()> {
    let command = with_old_names(Cli::command(), |name| std::env::var_os(name).is_some());
    let cli = Cli::from_arg_matches(&command.get_matches()).unwrap_or_else(|e| e.exit());
    match cli.command {
        ServerCommand::Run {
            store,
            listen,
            tls_certificate,
            tls_key,
            forwarded,
            admin,
            url,
            lighthouse: l,
        } => reference::run(reference::RunOptions {
            state: store.state,
            database: store.database,
            secret_file: store.secret_file,
            listen,
            tls_certificate,
            tls_key,
            forwarded,
            admin,
            url,
            lighthouse: l.lighthouse.then(|| lighthouse::LighthouseConfig {
                listen: l.lighthouse_listen,
                endpoint: l.lighthouse_endpoint.unwrap_or_default(),
                websocket: l
                    .lighthouse_websocket_listen
                    .zip(l.lighthouse_websocket_url)
                    .map(|(listen, url)| lighthouse::WebSocketConfig { listen, url }),
                relay: l.lighthouse_relay,
                lock_memory: l.lighthouse_lock_memory,
                local_api: l.lighthouse_local_api,
            }),
        }),
        ServerCommand::Import { store, config } => reference::import(
            &config,
            &store.state,
            store.database.as_deref(),
            &store.secret_file,
        ),
        ServerCommand::Code {
            server,
            name,
            groups,
            addresses,
            valid_for,
            machine,
        } => {
            let response = reference::admin(
                &server.admin()?,
                &AdminRequest::Code {
                    name,
                    groups,
                    addresses,
                    valid_for,
                    machine,
                },
            )?;
            safe_println!("{}", response.invite.unwrap_or_default());
            Ok(())
        }
        ServerCommand::Invite { server } => {
            let response = reference::admin(&server.admin()?, &AdminRequest::Invite)?;
            safe_println!("{}", response.invite.unwrap_or_default());
            Ok(())
        }
        ServerCommand::Devices { server } => {
            let response = reference::admin(&server.admin()?, &AdminRequest::Devices)?;
            for device in response.devices {
                safe_println!(
                    "{}  {}{}{}{}",
                    device.id,
                    device.name,
                    device.user.map(|u| format!("  ({u})")).unwrap_or_default(),
                    if device.machine { "  machine" } else { "" },
                    if device.removed { "  removed" } else { "" }
                );
            }
            Ok(())
        }
        ServerCommand::Remove { server, device } => {
            reference::admin(&server.admin()?, &AdminRequest::Remove { device })?;
            safe_println!("removed");
            Ok(())
        }
        ServerCommand::Login { server, name } => {
            let response = reference::admin(&server.admin()?, &AdminRequest::Login { name })?;
            let link = response.link.unwrap_or_default();
            if link.starts_with('/') {
                // before the setup, the server doesn't know its URL yet
                eprintln!(
                    "open this path at the server's address, e.g. https://weft.example.com{link}"
                );
            }
            safe_println!("{link}");
            Ok(())
        }
        ServerCommand::Logout {
            server,
            name,
            all: _,
        } => {
            let response = reference::admin(&server.admin()?, &AdminRequest::Logout { name })?;
            safe_println!("ended {} sessions", response.ended.unwrap_or_default());
            Ok(())
        }
        ServerCommand::Passkeys { server, command } => {
            let (remove, all) = match command {
                Some(PasskeysCommand::Remove { passkeys, all }) => (passkeys, all),
                None => (Vec::new(), false),
            };
            let removes = all || !remove.is_empty();
            let request = AdminRequest::Passkeys { remove, all };
            let response = reference::admin(&server.admin()?, &request)?;
            for passkey in &response.passkeys {
                let id = passkey.id.get(..SHOWN_ID).unwrap_or(&passkey.id);
                safe_println!(
                    "{id}  {}  {:?}  {} {}",
                    passkey.name,
                    passkey.label,
                    if removes { "removed, added" } else { "added" },
                    files::format_time(passkey.created)
                );
            }
            Ok(())
        }
        ServerCommand::RestrictCa { server } => {
            let response = reference::admin(&server.admin()?, &AdminRequest::RestrictCa)?;
            safe_println!("the CA now signs only for {}", response.networks.join(", "));
            Ok(())
        }
        ServerCommand::Audit { server, last } => {
            let response = reference::admin(&server.admin()?, &AdminRequest::Audit { last })?;
            for (time, text) in response.audit {
                // one entry, one line: text from elsewhere in one doesn't
                // pass for another
                let text = text.replace('\n', "\\n").replace('\t', "\\t");
                safe_println!("{}\t{}", files::format_time(time), for_terminal(&text));
            }
            Ok(())
        }
        ServerCommand::Lighthouse { config } => crate::node::daemon::run(&config, false),
        ServerCommand::Node => crate::node::privsep::node::run(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_line() {
        Cli::command().debug_assert();
    }

    #[test]
    fn passkeys_commands() {
        let parse = |args: &[&str]| {
            let args = ["peerlark-server", "passkeys"].iter().chain(args);
            match Cli::try_parse_from(args).map(|cli| cli.command) {
                Ok(ServerCommand::Passkeys { server, command }) => Some((server.admin, command)),
                _ => None,
            }
        };
        let (admin, command) = parse(&[]).unwrap();
        assert!(admin == DEFAULT_ADMIN && command.is_none());
        // --admin wherever it's put
        for args in [
            &["--admin", "/x", "remove", "key", "0123"][..],
            &["remove", "key", "--admin", "/x", "0123"],
        ] {
            let (admin, command) = parse(args).unwrap();
            let Some(PasskeysCommand::Remove { passkeys, all }) = command else {
                panic!("{args:?}");
            };
            assert!(admin == "/x" && passkeys == ["key", "0123"] && !all);
        }
        assert!(matches!(
            parse(&["remove", "--all"]),
            Some((_, Some(PasskeysCommand::Remove { all: true, .. })))
        ));
        assert!(parse(&["remove"]).is_none());
        assert!(parse(&["remove", "--all", "key"]).is_none());
    }

    #[test]
    fn variables_from_before() {
        let set = [
            "WEFT_SERVER_URL",
            "WEFT_SERVER_LISTEN",
            "PEERLARK_SERVER_LISTEN",
            "WEFT_SERVER_LIGHTHOUSE_RELAY",
        ];
        let command = with_old_names(Cli::command(), |name| set.contains(&name));
        let run = command.find_subcommand("run").unwrap();
        let env = |id: &str| {
            let arg = run.get_arguments().find(|a| a.get_id() == id).unwrap();
            arg.get_env().unwrap().to_str().unwrap().to_owned()
        };
        assert_eq!(env("url"), "WEFT_SERVER_URL");
        assert_eq!(env("lighthouse_relay"), "WEFT_SERVER_LIGHTHOUSE_RELAY");
        // both are set: the new one
        assert_eq!(env("listen"), "PEERLARK_SERVER_LISTEN");
        // neither is
        assert_eq!(env("state"), "PEERLARK_SERVER_STATE");
        // every option has a variable of the new name
        for command in Cli::command().get_subcommands() {
            for name in command.get_arguments().filter_map(|a| a.get_env()) {
                assert!(name.to_str().unwrap().starts_with("PEERLARK_SERVER_"));
            }
        }
    }

    #[test]
    fn state_from_before() {
        let tmp = std::env::temp_dir().join(format!("weft-server-state-{}", std::process::id()));
        let (new, old) = (tmp.join("peerlark-server"), tmp.join("weft-server"));
        let state = [new.to_str().unwrap(), old.to_str().unwrap()];
        assert_eq!(default_state(&state), new);
        // as in the image, which has the new one: a volume mounted at the
        // old one has the database
        std::fs::create_dir_all(&new).unwrap();
        assert_eq!(default_state(&state), new);
        std::fs::create_dir_all(&old).unwrap();
        assert_eq!(default_state(&state), old);
        std::fs::remove_dir_all(&tmp).unwrap();
    }
}
