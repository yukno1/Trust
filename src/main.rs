use etherparse::{self, IpNumber};
use std::collections::HashMap;
use std::io;
use std::net::Ipv4Addr;
use tun_tap::Iface;

mod tcp;

#[derive(Clone, Debug, Hash, Eq, PartialEq)]
struct Quad {
    dst: (Ipv4Addr, u16),
    src: (Ipv4Addr, u16),
}

fn main() -> io::Result<()> {
    let mut connections: HashMap<Quad, tcp::Connection> = Default::default();
    let mut nic = Iface::without_packet_info("tun0", tun_tap::Mode::Tun).expect("failed to cr");
    let mut buf = [0u8; 1500];
    loop {
        let nbytes = nic.recv(&mut buf[..])?;
        // if s/without_packet_info/new/;
        // let _eth_flags = u16::from_be_bytes([buf[0], buf[1]]);
        // let eth_proto = u16::from_be_bytes([buf[2], buf[3]]);
        // if eth_proto != 0x0800 {
        //     // not ipv4
        //     continue;
        //}
        // 
        // and also include on send
        // ignore non-ipv4 pkt
        match etherparse::Ipv4HeaderSlice::from_slice(&buf[..nbytes]) {
            // handle ipv4 pkt
            Ok(iph) => {
                let ip_src = iph.source_addr();
                let ip_dst = iph.destination_addr();

                let ip_hdr_sz = iph.slice().len();
                match iph.protocol() {
                    IpNumber::TCP => {
                        match etherparse::TcpHeaderSlice::from_slice(&buf[ip_hdr_sz..nbytes]) {
                            Ok(tcph) => {
                                use std::collections::hash_map::Entry;
                                let datai = ip_hdr_sz + tcph.slice().len();
                                // (srcip, srcport, dstip, dstport)
                                match connections.entry(Quad {
                                    src: (ip_src, tcph.source_port()),
                                    dst: (ip_dst, tcph.destination_port()),
                                }) {
                                    Entry::Occupied(mut c) => {
                                        c.get_mut().on_packet(
                                            &mut nic,
                                            iph,
                                            tcph,
                                            &buf[datai..nbytes],
                                        )?;
                                    }
                                    Entry::Vacant(mut e) => {
                                        if let Some(c) = tcp::Connection::accept(
                                            &mut nic,
                                            iph,
                                            tcph,
                                            &buf[datai..nbytes],
                                        )? {
                                            e.insert(c);
                                        }
                                    }
                                }
                            }
                            Err(e) => {
                                eprintln!("weird tcp packet {:?}", e);
                            }
                        }
                    }
                    _ => {}
                }
            }
            Err(e) => {
                // eprintln!("ignore weird packet {:?}", e);
            }
        }
    }
}
