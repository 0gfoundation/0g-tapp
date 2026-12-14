//! Each client's share of a limit, so that one client cannot take all of it. Used by the
//! bound-TLS listener for handshakes in progress, and by app-tls for its own limits.
//!
//! A global limit, such as connections or requests forwarded to the app, protects app-tls
//! and the app. On its own it hands the whole of itself to whoever asks first and holds on:
//! one client could fill it and lock everyone else out. A share per client means locking
//! everyone out takes many clients, not one.
//!
//! A client is its IP address. An IPv6 address counts by its /64, because one host commonly
//! has a whole /64 to itself. Clients behind one NAT share a share, so shares are generous.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};

/// Who a share is counted against.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Client(Option<IpAddr>);

impl Client {
    /// The client at `addr`. An address that is not known counts as one client.
    pub fn of(addr: Option<SocketAddr>) -> Self {
        Self(addr.map(|a| match a.ip() {
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => IpAddr::V4(v4),
                None => {
                    let mut s = v6.segments();
                    s[4..].fill(0);
                    IpAddr::V6(Ipv6Addr::from(s))
                }
            },
            v4 => v4,
        }))
    }
}

/// How much of one limit each client holds.
pub struct PerClient {
    max_each: usize,
    held: Mutex<HashMap<Client, usize>>,
}

impl PerClient {
    pub fn new(max_each: usize) -> Arc<Self> {
        Arc::new(Self {
            max_each,
            held: Mutex::new(HashMap::new()),
        })
    }

    /// One more for `client`, held until the [`Share`] is dropped, or `None` if it already
    /// holds its share.
    pub fn take(self: &Arc<Self>, client: Client) -> Option<Share> {
        let mut held = self.held.lock().unwrap_or_else(|e| e.into_inner());
        let n = held.entry(client).or_insert(0);
        if *n >= self.max_each {
            return None;
        }
        *n += 1;
        Some(Share {
            of: self.clone(),
            client,
        })
    }
}

/// One unit of a client's share.
pub struct Share {
    of: Arc<PerClient>,
    client: Client,
}

impl Drop for Share {
    fn drop(&mut self) {
        let mut held = self.of.held.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = held.get_mut(&self.client) {
            *n -= 1;
            if *n == 0 {
                held.remove(&self.client);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(s: &str) -> Client {
        Client::of(Some(s.parse().unwrap()))
    }

    #[test]
    fn a_client_gets_its_share_and_no_more_and_others_are_unaffected() {
        let p = PerClient::new(2);
        let a = at("192.0.2.1:1000");
        let (one, _two) = (p.take(a).unwrap(), p.take(a).unwrap());
        assert!(p.take(a).is_none());
        assert!(p.take(at("192.0.2.2:1000")).is_some());
        drop(one);
        assert!(p.take(a).is_some(), "a share given back can be taken again");
    }

    #[test]
    fn nothing_is_kept_for_a_client_that_holds_nothing() {
        let p = PerClient::new(1);
        drop(p.take(at("192.0.2.1:1")).unwrap());
        assert!(p.held.lock().unwrap().is_empty());
    }

    #[test]
    fn a_client_is_its_address_whatever_the_port_and_an_ipv6_one_its_slash_64() {
        assert_eq!(at("192.0.2.1:1"), at("192.0.2.1:2"));
        assert_ne!(at("192.0.2.1:1"), at("192.0.2.2:1"));
        assert_eq!(at("[2001:db8:1:2::1]:1"), at("[2001:db8:1:2:ffff::9]:1"));
        assert_ne!(at("[2001:db8:1:2::1]:1"), at("[2001:db8:1:3::1]:1"));
        assert_eq!(at("[::ffff:192.0.2.1]:1"), at("192.0.2.1:1"));
        assert_eq!(Client::of(None), Client::of(None));
    }
}
