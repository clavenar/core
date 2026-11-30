use clv_abi::LaunchParent;
use clv_abi::bridge::{BridgeFailure, HEADER_BYTES, HostRequest, MAX_WIRE_BYTES, request_id};

use crate::arch::monotonic_nanos;
use crate::drivers::virtio::console::Port;

#[derive(Clone, Copy)]
struct Exchange {
    owner: LaunchParent,
    request_id: usize,
    deadline: u64,
    reply: Option<Result<usize, BridgeFailure>>,
}

pub(crate) struct HostBridge {
    port: Port,
    exchange: Option<Exchange>,
    last_request_id: usize,
    // A partial frame and one receive buffer can coexist across goal changes.
    incoming: [u8; 2 * MAX_WIRE_BYTES],
    received: usize,
    failed: bool,
}

impl HostBridge {
    pub(crate) fn new(port: Port) -> Self {
        Self {
            port,
            exchange: None,
            last_request_id: 0,
            incoming: [0; 2 * MAX_WIRE_BYTES],
            received: 0,
            failed: false,
        }
    }

    pub(crate) fn port(&self) -> &Port {
        &self.port
    }

    pub(crate) fn submit(
        &mut self,
        owner: LaunchParent,
        id: usize,
        request: HostRequest,
        deadline: u64,
    ) -> Result<(), BridgeFailure> {
        if self.failed || self.exchange.is_some() || id <= self.last_request_id {
            return Err(BridgeFailure::Unavailable);
        }
        if monotonic_nanos() >= deadline {
            return Err(BridgeFailure::TimedOut);
        }
        let mut buffer = [0; MAX_WIRE_BYTES];
        let frame = request.encode(id as u64, &mut buffer);
        if !self
            .port
            .try_send(frame)
            .map_err(|_| BridgeFailure::Unavailable)?
        {
            return Err(BridgeFailure::Unavailable);
        }
        self.last_request_id = id;
        self.exchange = Some(Exchange {
            owner,
            request_id: id,
            deadline,
            reply: None,
        });
        Ok(())
    }

    /// Advances at most one receive buffer and delivers a complete matching frame.
    pub(crate) fn poll(
        &mut self,
        owner: LaunchParent,
        copy: impl FnOnce(u64, &[u8]) -> bool,
    ) -> Result<usize, BridgeFailure> {
        let exchange = self
            .exchange
            .filter(|exchange| exchange.owner == owner)
            .ok_or(BridgeFailure::Unavailable)?;
        let length = match self.prepare_reply() {
            Some(Ok(length)) => length,
            None => return Ok(0),
            Some(Err(error)) => {
                self.release(owner);
                return Err(error);
            }
        };
        let frame = &self.incoming[..length];
        if !copy(exchange.request_id as u64, frame) {
            // Keep the bytes for a retry within the original deadline.
            self.exchange = Some(Exchange {
                reply: None,
                ..exchange
            });
            return Err(BridgeFailure::Unavailable);
        }
        self.consume(length);
        self.release(owner);
        Ok(length)
    }

    pub(crate) fn release(&mut self, owner: LaunchParent) {
        if self
            .exchange
            .is_some_and(|exchange| exchange.owner == owner)
        {
            self.exchange = None;
        }
    }

    pub(crate) fn is_pending(&self) -> bool {
        self.exchange.is_some()
    }

    pub(crate) fn pending_request(&self) -> Option<(LaunchParent, u64)> {
        self.exchange
            .map(|exchange| (exchange.owner, exchange.deadline))
    }

    /// Retain an on-time frame or terminal error until the owner retries its saved syscall.
    pub(crate) fn prepare_reply(&mut self) -> Option<Result<usize, BridgeFailure>> {
        let mut exchange = self.exchange?;
        if exchange.reply.is_none() {
            exchange.reply = self.read_reply(exchange).transpose();
            self.exchange = Some(exchange);
        }
        exchange.reply
    }

    fn read_reply(&mut self, exchange: Exchange) -> Result<Option<usize>, BridgeFailure> {
        if monotonic_nanos() >= exchange.deadline {
            return Err(BridgeFailure::TimedOut);
        }
        // A framing or device error retires the port for future submissions.
        let length = self
            .next_matching_frame(exchange.request_id as u64)
            .inspect_err(|_| self.failed = true)?;
        if monotonic_nanos() >= exchange.deadline {
            return Err(BridgeFailure::TimedOut);
        }
        Ok(length)
    }

    fn next_matching_frame(&mut self, id: u64) -> Result<Option<usize>, BridgeFailure> {
        if let Some(length) = self.buffered_reply(id)? {
            return Ok(Some(length));
        }
        let mut chunk = [0; MAX_WIRE_BYTES];
        let Some(count) = self
            .port
            .try_read(&mut chunk)
            .map_err(|_| BridgeFailure::Unavailable)?
        else {
            return Ok(None);
        };
        // Reading only when the front frame is incomplete leaves room for the chunk.
        let end = self.received + count;
        self.incoming[self.received..end].copy_from_slice(&chunk[..count]);
        self.received = end;
        self.buffered_reply(id)
    }

    fn buffered_reply(&mut self, id: u64) -> Result<Option<usize>, BridgeFailure> {
        // Discard every stale frame already buffered. A matching frame can share its IRQ.
        while let Some(length) = self.complete_length()? {
            if request_id(&self.incoming[..length]) == Some(id) {
                return Ok(Some(length));
            }
            self.consume(length);
        }
        Ok(None)
    }

    fn complete_length(&self) -> Result<Option<usize>, BridgeFailure> {
        if self.received == 0 {
            return Ok(None);
        }
        let length = usize::from(self.incoming[0]);
        if !(HEADER_BYTES..=MAX_WIRE_BYTES).contains(&length) {
            return Err(BridgeFailure::InvalidReply);
        }
        Ok((length <= self.received).then_some(length))
    }

    fn consume(&mut self, length: usize) {
        self.incoming.copy_within(length..self.received, 0);
        self.received -= length;
    }
}
