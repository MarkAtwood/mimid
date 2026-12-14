//! A loopback port for a `mimid` child process to bind, held by the test
//! until that process is gone (beads mimid-5g13, mimid-hehk.337).

/// A loopback port picked for a `mimid` to bind, held until dropped.
///
/// The socket holding it is bound with `SO_REUSEADDR` and never listens,
/// so `mimid`, whose listeners are bound with `SO_REUSEADDR` too (tokio
/// sets it on Unix), can bind and listen on the same address. Linux gives
/// no other socket the port while it is held: a bind to port 0 counts the
/// held address as a conflict, and the automatic bind of an outgoing
/// connection skips every port with a bound socket. A port picked and
/// then released could go to either in the time before `mimid` bound it,
/// which is how a parallel test once made `mimid` exit with "Address
/// already in use".
pub struct Port {
    number: u16,
    _held: tokio::net::TcpSocket,
}

impl std::fmt::Display for Port {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.number.fmt(f)
    }
}

/// A free loopback port, held until the returned [`Port`] is dropped.
pub fn free_port() -> Port {
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.set_reuseaddr(true).unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    Port {
        number: socket.local_addr().unwrap().port(),
        _held: socket,
    }
}
