//! Association entre une demande locale, sa réponse et la durée de la session.
use super::ipv4::{Direction, Kind, Message, decode, encode};

pub enum Session<'a> {
    Ready,
    Waiting(Message<'a>),
    Closed,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Received {
    Invalid,
    Unmatched,
    Matched,
    Answer(usize),
    Closed,
}

impl<'a> Session<'a> {
    pub fn request(&mut self, id: u16, seq: u16, data: &'a [u8], out: &mut [u8]) -> Option<usize> {
        if !matches!(self, Self::Ready) {
            return None;
        }
        let msg = Message {
            kind: Kind::Request,
            id,
            seq,
            data,
        };
        let len = encode(&msg, out)?;
        *self = Self::Waiting(msg);
        Some(len)
    }

    pub fn receive(&mut self, frame: &[u8], out: &mut [u8]) -> Received {
        if matches!(self, Self::Closed) {
            return Received::Closed;
        }
        let Some(msg) = decode(frame, Direction::Rx) else {
            return Received::Invalid;
        };
        match msg.kind {
            Kind::Request => encode(
                &Message {
                    kind: Kind::Reply,
                    ..msg
                },
                out,
            )
            .map_or(Received::Invalid, Received::Answer),
            Kind::Reply => {
                if let Self::Waiting(req) = self
                    && (msg.id, msg.seq, msg.data) == (req.id, req.seq, req.data)
                {
                    *self = Self::Ready;
                    Received::Matched
                } else {
                    Received::Unmatched
                }
            }
        }
    }

    pub fn close(&mut self) {
        *self = Self::Closed;
    }
}
