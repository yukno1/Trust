use std::io;

use etherparse::IpNumber;
use tun_tap::Iface;

/// Send Sequence Space (RFC 793 S3.2 F4)
/// ```
///                    1         2          3          4      
///               ----------|----------|----------|----------
///                      SND.UNA    SND.NXT    SND.UNA        
///                                           +SND.WND        
///         1 - old sequence numbers which have been acknowledged  
///         2 - sequence numbers of unacknowledged data            
///         3 - sequence numbers allowed for new data transmission
///         4 - future sequence numbers which are not yet allowed
/// ```
struct SendSeqSp {
    // send unack
    una: u32,
    // send next
    nxt: u32,
    // send window
    wnd: u16,
    // send urgent ptr
    up: bool,
    // segment seq number used for last window update
    wl1: usize,
    // segment ack number used for last window update
    wl2: usize,
    // initial send seq number
    iss: u32,
}

/// Receive Sequence Space (RFC 793 S3.2 F5)
///```
///                     1          2          3      
///                 ----------|----------|----------
///                         RCV.NXT    RCV.NXT        
///                                 +RCV.WND        
///     1 - old sequence numbers which have been acknowledged  
///     2 - sequence numbers allowed for new reception         
///     3 - future sequence numbers which are not yet allowed
///```
struct RecvSeqSp {
    // recv next
    nxt: u32,
    // recv window
    wnd: u16,
    // recv urgent ptr
    up: bool,
    // initial rcvd seq number
    irs: u32,
}

enum State {
    // Closed,
    // Listen,
    SynRcvd,
    Estab,
}

pub struct Connection {
    state: State,
    send: SendSeqSp,
    recv: RecvSeqSp,
    ip: etherparse::Ipv4Header,
}

// impl Default for Connection {
//     fn default() -> Self {
//         // State::Closed
//         Connection{
//             state: State::Listen,
//         }
//     }
// }

impl Connection {
    pub fn accept<'a>(
        nic: &mut Iface,
        iph: etherparse::Ipv4HeaderSlice<'a>,
        tcph: etherparse::TcpHeaderSlice<'a>,
        data: &'a [u8],
    ) -> io::Result<Option<Self>> {
        eprintln!(
            // print rcvd pkt info
            "{}:{} -> {}:{} {}B of TCP packet",
            iph.source_addr(),
            tcph.source_port(),
            iph.destination_addr(),
            tcph.destination_port(),
            data.len(),
        );

        let mut buf = [0u8; 1500];

        // only expect syn
        if !tcph.syn() {
            return Ok(None);
        }

        let iss = 0;
        let mut c = Connection {
            state: State::SynRcvd,
            send: SendSeqSp {
                iss,
                una: iss,
                nxt: iss + 1,
                wnd: 10,
                up: false,
                wl1: 0,
                wl2: 0,
            },
            recv: RecvSeqSp {
                irs: tcph.sequence_number(),
                nxt: tcph.sequence_number() + 1,
                wnd: tcph.window_size(),
                up: false,
            },
            ip: etherparse::Ipv4Header::new(
                0,
                64,
                IpNumber::TCP,
                iph.destination_addr().octets(),
                iph.source_addr().octets(),
            )
            .unwrap(),
        };

        // start establishing connection
        // send syn.ack
        let mut syn_ack = etherparse::TcpHeader::new(
            tcph.destination_port(),
            tcph.source_port(),
            c.send.iss,
            c.send.wnd,
        );
        syn_ack.acknowledgment_number = c.recv.nxt;
        syn_ack.syn = true;
        syn_ack.ack = true;
        c.ip.set_payload_len(syn_ack.header_len() + 0);

        // kernel will do the job
        // syn_ack.checksum = syn_ack
        //     .calc_checksum_ipv4(&c.ip, &[])
        //     .expect("failed to compute checksum");

        // eprintln!("got ip header:\n{:02x?}", iph);
        // eprintln!("got tcp header:\n{:02x?}", tcph);

        // write out headers
        let unwritten = {
            let mut unwritten = &mut buf[..];
            c.ip.write(&mut unwritten);
            syn_ack.write(&mut unwritten);
            unwritten.len()
        };
        // eprintln!("responding with {:02x?}", &buf[..buf.len() - unwritten]);

        nic.send(&buf[..unwritten])?;

        Ok(Some(c))
    }

    pub fn on_packet<'a>(
        &mut self,
        nic: &mut Iface,
        iph: etherparse::Ipv4HeaderSlice<'a>,
        tcph: etherparse::TcpHeaderSlice<'a>,
        data: &'a [u8],
    ) -> io::Result<()> {
        // 1. check sequence numbers are valid (RFC 793 S3.3)
        //
        // acceptable ack check
        // SND.UNA < SEG.ACK =< SND.NXT
        // remember wrapping!
        let ackn = tcph.acknowledgment_number();
        if !is_btw_wrapped(self.send.una, ackn, self.send.nxt.wrapping_add(1)) {
            return Ok(());
        }
        //
        // valid segment check
        // ok if it acks at least 1 byte, which means
        // at least one of the following is true:
        //
        // RCV.NXT =< SEG.SEQ < RCV.NXT+RCV.WND
        // RCV.NXT =< SEG.SEQ+SEG.LEN-1 < RCV.NXT+RCV.WND
        //
        let seqn = tcph.sequence_number();
        let mut slen = data.len() as u32;
        if tcph.fin() {
            slen += 1;
        }
        if tcph.syn() {
            slen += 1;
        }
        let wind = self.recv.nxt.wrapping_add(self.recv.wnd as u32);
        if slen == 0 {
            // sero-length segment has seperate rules for acceptance
            if self.recv.wnd == 0 {
                if seqn != self.recv.nxt {
                    return Ok(());
                }
            } else if !is_btw_wrapped(self.recv.nxt.wrapping_sub(1), seqn, wind) {
                return Ok(());
            }
        } else {
            if self.recv.wnd == 0 {
                return Ok(());
            } else if !is_btw_wrapped(self.recv.nxt.wrapping_sub(1), seqn, wind)
                && !is_btw_wrapped(self.recv.nxt.wrapping_sub(1), seqn + slen - 1, wind)
            {
                return Ok(());
            }
        }

        match self.state {
            State::SynRcvd => {
                // expect to get ack on our syn
            }
            State::Estab => {
                unimplemented!();
            }
        }

        Ok(())
    }
}

fn is_btw_wrapped(start: u32, x: u32, end: u32) -> bool {
    use std::cmp::Ordering;
    match start.cmp(&x) {
        Ordering::Equal => return false,
        Ordering::Less => {
            // we have:
            //
            //  0 |---------S-----X----------------| (wraparound)
            //
            // X is btw S & E (S<X<E) iff !(S <= E <= X)
            //
            //  0 |---------S-----X---E------------| (wraparound)
            //
            //  0 |----E----S-----X----------------| (wraparound)
            //
            // but *not* in these cases
            //
            //  0 |---------S-----E---X------------| (wraparound)
            //
            //  0 |---------|-----X----------------| (wraparound)
            //            ^-S+E
            //
            //  0 |---------S-----|----------------| (wraparound)
            //                  ^-X+E
            //
            // i.e., iff !(S <= E <= X)
            if end >= start && end <= x {
                return false;
            }
        }
        Ordering::Greater => {
            // we have:
            //
            //  0 |---------X-----S----------------| (wraparound)
            //
            // X is btw S & E (S<X<E) iff !(S <= E <= X)
            //
            //  0 |---------X--E--S----------------| (wraparound)
            //
            // but *not* in these cases
            //
            //  0 |---------X-----S---E------------| (wraparound)
            //
            //  0 |-----E---X-----S----------------| (wraparound)
            //
            //  0 |---------|-----S----------------| (wraparound)
            //              ^-X+E
            //
            //  0 |---------X-----|----------------| (wraparound)
            //                    ^-S+E
            //
            // i.e., iff S < E < X
            if end > x && end < start {
            } else {
                return false;
            }
        }
    }
    true
}
