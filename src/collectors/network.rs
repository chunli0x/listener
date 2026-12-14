use super::{Collector, Context};
use crate::event::{Actor, Observation};
use anyhow::Result;
use serde_json::json;
use std::{
    collections::HashSet,
    fs::File,
    io::{BufRead, BufReader},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
};

pub fn endpoint(value: &str, ipv6: bool) -> Option<SocketAddr> {
    let (address, port) = value.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    let ip = if ipv6 {
        if address.len() != 32 || !address.is_ascii() {
            return None;
        }
        let mut bytes = [0; 16];
        for (i, chunk) in bytes.chunks_mut(4).enumerate() {
            chunk.copy_from_slice(
                &u32::from_str_radix(&address[i * 8..i * 8 + 8], 16)
                    .ok()?
                    .to_ne_bytes(),
            );
        }
        IpAddr::V6(Ipv6Addr::from(bytes))
    } else {
        IpAddr::V4(Ipv4Addr::from(
            u32::from_str_radix(address, 16).ok()?.to_ne_bytes(),
        ))
    };
    Some(SocketAddr::new(ip, port))
}

#[derive(Debug)]
struct Socket {
    protocol: &'static str,
    local: SocketAddr,
    remote: SocketAddr,
    state: u8,
    inode: u64,
    uid: u32,
}

fn parse(line: &str, protocol: &'static str, ipv6: bool) -> Option<Socket> {
    let fields: Vec<_> = line.split_whitespace().collect();
    Some(Socket {
        protocol,
        local: endpoint(fields.get(1)?, ipv6)?,
        remote: endpoint(fields.get(2)?, ipv6)?,
        state: u8::from_str_radix(fields.get(3)?, 16).ok()?,
        uid: fields.get(7)?.parse().ok()?,
        inode: fields.get(9)?.parse().ok()?,
    })
}

pub struct Network {
    previous: HashSet<String>,
    max_sockets: usize,
    warned: bool,
}

impl Network {
    pub fn new(max_sockets: usize) -> Self {
        Self {
            previous: HashSet::new(),
            max_sockets,
            warned: false,
        }
    }
}

impl Collector for Network {
    fn name(&self) -> &'static str {
        "network"
    }
    fn collect(&mut self, context: &Context<'_>) -> Result<Vec<Observation>> {
        let mut sockets = Vec::new();
        let mut capped = false;
        let mut readable = 0;
        for (path, protocol, ipv6) in [
            ("tcp", "tcp", false),
            ("tcp6", "tcp6", true),
            ("udp", "udp", false),
            ("udp6", "udp6", true),
        ] {
            let Ok(file) = File::open(format!("/proc/net/{path}")) else {
                continue;
            };
            readable += 1;
            for line in BufReader::new(file)
                .lines()
                .skip(1)
                .take(self.max_sockets + 1)
            {
                if sockets.len() == self.max_sockets {
                    capped = true;
                    break;
                }
                if let Some(socket) = parse(&line?, protocol, ipv6) {
                    sockets.push(socket);
                }
            }
        }
        anyhow::ensure!(readable > 0, "cannot read /proc/net socket tables");
        if capped && !self.warned {
            eprintln!("network: socket cap reached; observations are incomplete");
            self.warned = true;
        }
        let listeners: HashSet<_> = sockets
            .iter()
            .filter(|s| s.protocol.starts_with("tcp") && s.state == 10)
            .map(|s| (s.protocol, s.local.port()))
            .collect();
        let mut next = HashSet::new();
        let mut events = Vec::new();
        for socket in sockets {
            let process = context
                .snapshot
                .sockets
                .get(&socket.inode)
                .and_then(|pid| context.snapshot.processes.get(pid));
            // TCP direction is inferred from visible listening ports, not a packet trace.
            let action = if socket.state == 10 && socket.protocol.starts_with("tcp") {
                "listen"
            } else if socket.remote.port() == 0 {
                "bound"
            } else if listeners.contains(&(socket.protocol, socket.local.port())) {
                "inbound_observed"
            } else {
                "outbound_observed"
            };
            let target = if action == "listen" || action == "bound" {
                socket.local
            } else {
                socket.remote
            };
            let key = format!(
                "{}:{}:{}:{}:{}:{:?}",
                socket.protocol,
                socket.inode,
                socket.local,
                socket.remote,
                socket.state,
                process.map(|p| (p.pid, p.start))
            );
            if !self.previous.contains(&key) {
                let actor = process.map(|p| p.actor()).unwrap_or_else(|| Actor {
                    user: Some(socket.uid.to_string()),
                    ..Actor::default()
                });
                events.push(Observation::new("network", action, actor, format!("{}://{target}", socket.protocol), json!({"local": socket.local.to_string(), "remote": socket.remote.to_string(), "protocol": socket.protocol, "state": socket.state, "inode": socket.inode, "direction_inferred": true})));
            }
            next.insert(key);
        }
        self.previous = next;
        Ok(events)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn proc_endpoints_and_socket_columns() {
        assert_eq!(
            endpoint("0100007F:1F90", false).unwrap().to_string(),
            "127.0.0.1:8080"
        );
        assert_eq!(
            endpoint("00000000000000000000000001000000:0016", true)
                .unwrap()
                .to_string(),
            "[::1]:22"
        );
        assert!(endpoint("oops:bad", true).is_none());
        let socket = parse("0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000 1000 0 12345 1", "tcp", false).unwrap();
        assert_eq!(socket.inode, 12345);
        assert_eq!(socket.uid, 1000);
        assert_eq!(socket.state, 10);
    }
}
