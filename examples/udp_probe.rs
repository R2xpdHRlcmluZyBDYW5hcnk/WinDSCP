//! CI-only test sender. Bind before the rule exists and keep that socket until EOF.
use std::{io, net::UdpSocket};

fn main() -> io::Result<()> {
    let socket = UdpSocket::bind("0.0.0.0:0")?;
    socket.set_ttl(1)?;
    println!("bound");
    for line in io::stdin().lines() {
        if line? == "send" {
            // TEST-NET-1, TTL 1. No remote server or reply required.
            for _ in 0..3 {
                socket.send_to(b"WinDSCP test", "192.0.2.1:3478")?;
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
        }
    }
    Ok(())
}
