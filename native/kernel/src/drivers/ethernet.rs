//! Ethernet frame operations shared by native network transports.

#[cfg(target_arch = "riscv64")]
use super::gem;
use super::virtio::net::{self, Readiness};

pub(crate) use super::virtio::net::BUFFER_BYTES;

pub(crate) enum NetError {
    Virtio(net::NetError),
    #[cfg(target_arch = "riscv64")]
    Gem(gem::LinkError),
}

impl NetError {
    pub(crate) fn requires_restart(&self) -> bool {
        match self {
            Self::Virtio(error) => error.requires_restart(),
            #[cfg(target_arch = "riscv64")]
            Self::Gem(_) => false,
        }
    }

    pub(crate) fn report(self) {
        match self {
            Self::Virtio(error) => error.report(),
            #[cfg(target_arch = "riscv64")]
            Self::Gem(error) => error.report(),
        }
    }
}

pub(crate) enum Nic {
    Virtio(net::Nic),
    #[cfg(target_arch = "riscv64")]
    Gem(gem::Nic),
}

impl Nic {
    #[cfg(target_arch = "riscv64")]
    pub(crate) fn base(&self) -> usize {
        match self {
            Self::Virtio(nic) => nic.base(),
            Self::Gem(nic) => nic.base(),
        }
    }

    pub(crate) fn mac(&self) -> [u8; 6] {
        match self {
            Self::Virtio(nic) => nic.mac(),
            #[cfg(target_arch = "riscv64")]
            Self::Gem(nic) => nic.mac(),
        }
    }

    pub(crate) fn interrupt_source(&self) -> Option<u32> {
        match self {
            Self::Virtio(nic) => Some(nic.interrupt_source()),
            #[cfg(target_arch = "riscv64")]
            Self::Gem(nic) => nic.interrupt_source(),
        }
    }

    pub(crate) fn enable_interrupt(&self) {
        match self {
            Self::Virtio(nic) => nic.enable_interrupt(),
            #[cfg(target_arch = "riscv64")]
            Self::Gem(nic) => nic.enable_interrupt(),
        }
    }

    #[cfg(target_arch = "riscv64")]
    pub(crate) fn acknowledge_interrupt(&self) {
        match self {
            Self::Virtio(nic) => nic.acknowledge_interrupt(),
            Self::Gem(nic) => nic.acknowledge_interrupt(),
        }
    }

    pub(crate) fn deadline(&self) -> Option<u64> {
        match self {
            Self::Virtio(nic) => nic.deadline(),
            #[cfg(target_arch = "riscv64")]
            Self::Gem(nic) => nic.deadline(),
        }
    }

    pub(crate) fn poll(&mut self) -> Result<Readiness, NetError> {
        match self {
            Self::Virtio(nic) => nic.poll().map_err(NetError::Virtio),
            #[cfg(target_arch = "riscv64")]
            Self::Gem(nic) => nic
                .poll()
                .map(|(receive, transmit)| Readiness { receive, transmit })
                .map_err(NetError::Gem),
        }
    }

    pub(crate) fn transmit_ready(&mut self) -> Result<bool, NetError> {
        match self {
            Self::Virtio(nic) => nic.transmit_ready().map_err(NetError::Virtio),
            #[cfg(target_arch = "riscv64")]
            Self::Gem(nic) => nic.transmit_ready().map_err(NetError::Gem),
        }
    }

    pub(crate) fn receive_frame<'a>(
        &mut self,
        packet: &'a mut [u8; BUFFER_BYTES],
    ) -> Result<Option<&'a [u8]>, NetError> {
        match self {
            Self::Virtio(nic) => nic.receive_frame(packet).map_err(NetError::Virtio),
            #[cfg(target_arch = "riscv64")]
            Self::Gem(nic) => Ok(nic.receive_frame(packet)),
        }
    }

    pub(crate) fn send_frame(&mut self, frame: &[u8]) -> Result<(), NetError> {
        match self {
            Self::Virtio(nic) => nic.send_frame(frame).map_err(NetError::Virtio),
            #[cfg(target_arch = "riscv64")]
            Self::Gem(nic) => nic.send_frame(frame).map_err(NetError::Gem),
        }
    }
}

pub(crate) fn retire(interface: &mut Option<Nic>, error: NetError) {
    shutdown(interface);
    error.report();
}

pub(crate) fn shutdown(interface: &mut Option<Nic>) {
    match interface.take() {
        Some(Nic::Virtio(nic)) => nic.shutdown(),
        #[cfg(target_arch = "riscv64")]
        Some(Nic::Gem(nic)) => nic.shutdown(),
        None => {}
    }
}
