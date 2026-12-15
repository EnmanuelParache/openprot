// Licensed under the Apache-2.0 license
// SPDX-License-Identifier: Apache-2.0

//! The type that the firmware of a Device builds from 1 config and drives.

use openprot_ocp_recovery_api::command::Transport;
use openprot_ocp_recovery_api::regs::{DeviceState, HwStatus};

use crate::dispatch::{dispatch_read, dispatch_write};
use crate::flow::{self, MAX_FLOW_RESPONSE_LEN};
#[cfg(doc)]
use crate::flow::{FlowError, FlowLoopback, RecoveryFlow};
use crate::registers::{RecoveryDeviceConfig, RecoveryInterface};
use crate::staging::FifoSink;

/// The recovery interface of the Device and the FIFO sink that stages each
/// image.
///
/// The transport server hands each register access of the Recovery Agent to
/// [`RecoveryDeviceServer::dispatch_write`] or
/// [`RecoveryDeviceServer::dispatch_read`]. [`RecoveryFlow`] describes how
/// the recovery flow reports the recovery state and polls for the commands of
/// the Recovery Agent through [`RecoveryDeviceServer::serve_flow`].
///
/// # Examples
///
/// The firmware of a Device builds the `RecoveryDeviceServer` from a
/// [`RecoveryDeviceConfig`], and the recovery flow reports recovery mode. The
/// serving loop hands the writes of the Recovery Agent to `dispatch_write`: the
/// image size, the image in 1 chunk and the activation. [`FlowLoopback`] stands
/// in for the IPC between the 2 contexts, so the example runs both in 1 thread.
///
/// ```
/// # use core::cell::RefCell;
/// # use openprot_ocp_recovery_api::command::{Length, RecoveryCommand, Transport};
/// # use openprot_ocp_recovery_api::regs::{
/// #     Capabilities, ComponentMemorySpace, DeviceRecoveryStatus, FifoEntryCount,
/// #     FifoReset, FifoSize, HeartbeatPeriod, IndirectFifoCtrl, IndirectFifoStatus,
/// #     MaxResponseTime, MaxTransferSize, RecoveryCtrl, RecoveryImageActivation,
/// #     RecoveryImageIndex, RecoveryImageSelection, RecoveryReason,
/// #     RecoveryReasonCode, ReportedState,
/// # };
/// # use openprot_ocp_recovery_server::{
/// #     ActivationRequest, FlowError, FlowLoopback, RamStaging, RecoveryDeviceConfig,
/// #     RecoveryDeviceServer, RecoveryFlow,
/// # };
/// # const DEVICE_ID_LEN: usize = match RecoveryCommand::DeviceId.length() {
/// #     Length::Range { min, .. } => min,
/// #     Length::Fixed(_) | Length::Payload { .. } => panic!("DEVICE_ID has a range"),
/// # };
/// # /// A whole number of FIFO entries, pushed in 1 write of the max transfer size.
/// # const IMAGE: &[u8] = &[0x5a; 8];
/// # const IMAGE_SIZE: FifoEntryCount =
/// #     FifoEntryCount::from_bytes_exact(IMAGE.len() as u64).expect("whole entries");
/// # const INDIRECT_FIFO_STATUS: IndirectFifoStatus = IndirectFifoStatus::code_region(
/// #     FifoSize {
/// #         entry_count: IMAGE_SIZE.saturating_add(FifoEntryCount::new(
/// #             IndirectFifoStatus::RESERVED_ENTRY_COUNT,
/// #         )),
/// #     },
/// #     MaxTransferSize { entry_count: IMAGE_SIZE },
/// # )
/// # .expect("the max transfer size fits the FIFO");
/// # const FIRST_IMAGE: RecoveryImageIndex =
/// #     RecoveryImageIndex::new(0).expect("the image index 0 fits the field");
/// # fn main() -> Result<(), FlowError> {
/// # let config = RecoveryDeviceConfig {
/// #     capabilities: Capabilities::IDENTIFICATION
/// #         .union(Capabilities::DEVICE_STATUS)
/// #         .union(Capabilities::PUSH_C_IMAGE_SUPPORT)
/// #         .union(Capabilities::FLASHLESS_BOOT)
/// #         .union(Capabilities::FIFO_CMS_SUPPORT),
/// #     cms_count: 1,
/// #     max_response_time: MaxResponseTime { exponent: 0 },
/// #     heartbeat_period: HeartbeatPeriod::NOT_SUPPORTED,
/// #     device_id: &[0; DEVICE_ID_LEN],
/// #     indirect_fifo_status: INDIRECT_FIFO_STATUS,
/// # };
/// let staging = RamStaging::<{ IMAGE.len() }>::new();
/// let device = RefCell::new(RecoveryDeviceServer::new(config, staging));
/// let mut flow = RecoveryFlow::new(FlowLoopback::new(&device));
/// let reason = RecoveryReasonCode::spec(RecoveryReason::FlashlessStreamingBoot);
/// flow.set_device_state(ReportedState::RecoveryMode(reason))?;
/// flow.set_recovery_status(DeviceRecoveryStatus::AwaitingRecoveryImage, FIRST_IMAGE)?;
///
/// let cms = ComponentMemorySpace::new(0);
/// let selection = RecoveryImageSelection::UseRecoveryImageFromCms;
/// let size = IndirectFifoCtrl::agent_write(cms, FifoReset::Reset, IMAGE_SIZE);
/// let activate =
///     RecoveryCtrl::agent_write(cms, selection, RecoveryImageActivation::ActivateRecoveryImage);
/// let mut serving = device.borrow_mut();
/// serving.dispatch_write(RecoveryCommand::IndirectFifoCtrl as u8, &size, Transport::Smbus);
/// serving.dispatch_write(RecoveryCommand::IndirectFifoData as u8, IMAGE, Transport::Smbus);
/// serving.dispatch_write(RecoveryCommand::RecoveryCtrl as u8, &activate, Transport::Smbus);
/// assert!(serving.sink().is_complete());
/// // `FlowLoopback` fails each flow request while `serving` holds `device`.
/// drop(serving);
///
/// assert_eq!(flow.take_activation()?, Some(ActivationRequest { cms, selection }));
/// # Ok(())
/// # }
/// ```
pub struct RecoveryDeviceServer<S: FifoSink> {
    iface: RecoveryInterface,
    sink: S,
}

impl<S: FifoSink> RecoveryDeviceServer<S> {
    /// Builds the interface from `config` and stages each image in `sink`.
    /// The interface starts as [`RecoveryInterface::new`] describes.
    pub fn new<const N: usize>(config: RecoveryDeviceConfig<N>, sink: S) -> Self {
        Self {
            iface: RecoveryInterface::new(config),
            sink,
        }
    }

    /// Serves 1 write of the Recovery Agent, as [`dispatch_write`] describes.
    pub fn dispatch_write(&mut self, command_byte: u8, bytes: &[u8], transport: Transport) {
        dispatch_write(
            &mut self.iface,
            &mut self.sink,
            command_byte,
            bytes,
            transport,
        );
    }

    /// Serves 1 read of the Recovery Agent into `resp`, as [`dispatch_read`]
    /// describes.
    #[must_use]
    pub fn dispatch_read(&mut self, command_byte: u8, resp: &mut [u8]) -> Option<usize> {
        dispatch_read(&mut self.iface, command_byte, resp)
    }

    /// The FIFO sink, which holds the staged image.
    pub fn sink(&self) -> &S {
        &self.sink
    }

    /// Serves 1 flow request of the recovery flow and writes the response
    /// into `response`. Returns the length of the response.
    ///
    /// The serving loop calls `serve_flow` between 2 register accesses, for
    /// each flow request that the transport of the recovery flow delivers.
    /// For a request with an undefined op byte, length or field, `serve_flow`
    /// changes no register and answers with the malformed request status,
    /// which [`RecoveryFlow`] returns as [`FlowError::MalformedRequest`].
    #[must_use]
    pub fn serve_flow(
        &mut self,
        request: &[u8],
        response: &mut [u8; MAX_FLOW_RESPONSE_LEN],
    ) -> usize {
        flow::serve_flow(&mut self.iface, request, response)
    }

    /// See [`RecoveryInterface::tick_heartbeat`].
    pub fn tick_heartbeat(&mut self) {
        self.iface.tick_heartbeat();
    }

    /// See [`RecoveryInterface::hw_status_mut`].
    pub fn hw_status_mut(&mut self) -> &mut HwStatus {
        self.iface.hw_status_mut()
    }

    /// See [`RecoveryInterface::set_crc_error`].
    pub fn set_crc_error(&mut self) {
        self.iface.set_crc_error();
    }

    /// See [`RecoveryInterface::set_length_write_error`].
    pub fn set_length_write_error(&mut self) {
        self.iface.set_length_write_error();
    }

    /// See [`RecoveryInterface::device_state`].
    pub fn device_state(&self) -> DeviceState {
        self.iface.device_state()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flow::{FlowLoopback, RecoveryFlow};
    use crate::ram_staging::RamStaging;
    use crate::registers::ResetRequest;
    use core::cell::RefCell;
    use openprot_ocp_recovery_api::command::{RecoveryCommand, MAX_REGISTER_RESPONSE};
    use openprot_ocp_recovery_api::regs::{
        Capabilities, DeviceRecoveryStatus, DeviceReset, DeviceResetControl, DeviceStatus,
        FifoEntryCount, FifoSize, ForcedRecovery, Heartbeat, HeartbeatPeriod, HwStatusBits,
        IndirectFifoStatus, InterfaceControl, MaxResponseTime, MaxTransferSize, RecoveryImageIndex,
        RecoveryReason, RecoveryReasonCode, RecoveryRegister, ReportedState,
    };
    use zerocopy::FromBytes;

    /// The length of the fixed fields of `DEVICE_ID`, with no vendor data:
    /// the shortest `DEVICE_ID` that `RecoveryInterface::new` accepts.
    const DEVICE_ID_LEN: usize = 24;

    const DEVICE_ID: &[u8; DEVICE_ID_LEN] = &[0; DEVICE_ID_LEN];

    /// The number of component memory spaces `PROT_CAP` reports.
    const CMS_COUNT: u8 = 1;

    /// The `PROT_CAP` bits that `HW_STATUS` and `DEVICE_RESET` check.
    const CAPABILITIES: Capabilities = Capabilities::IDENTIFICATION
        .union(Capabilities::HARDWARE_STATUS)
        .union(Capabilities::DEVICE_RESET)
        .union(Capabilities::MGMT_RESET)
        .union(Capabilities::FORCED_RECOVERY);

    /// A FIFO size that `IndirectFifoStatus::code_region` accepts with
    /// `MAX_TRANSFER`. The test writes no image, so each pair of sizes that
    /// `code_region` accepts fits the test.
    const FIFO_SIZE: FifoSize = FifoSize {
        entry_count: FifoEntryCount::new(64),
    };

    /// A max transfer size below `FIFO_SIZE`.
    const MAX_TRANSFER: MaxTransferSize = MaxTransferSize {
        entry_count: FifoEntryCount::new(8),
    };

    /// Capacity of the staging memory in the test.
    const STAGING_CAPACITY: usize = 0x100;

    type Server = RecoveryDeviceServer<RamStaging<STAGING_CAPACITY>>;

    /// A server in recovery mode, which the recovery flow reported through a
    /// `FlowLoopback`.
    fn recovery_mode_server() -> RefCell<Server> {
        let indirect_fifo_status = IndirectFifoStatus::code_region(FIFO_SIZE, MAX_TRANSFER)
            .expect("the sizes are a valid code region");
        let config = RecoveryDeviceConfig {
            capabilities: CAPABILITIES,
            cms_count: CMS_COUNT,
            max_response_time: MaxResponseTime { exponent: 0 },
            heartbeat_period: HeartbeatPeriod::NOT_SUPPORTED,
            device_id: DEVICE_ID,
            indirect_fifo_status,
        };
        let server = RefCell::new(RecoveryDeviceServer::new(config, RamStaging::new()));
        let mut flow = RecoveryFlow::new(FlowLoopback::new(&server));
        flow.set_device_state(ReportedState::RecoveryMode(RecoveryReasonCode::spec(
            RecoveryReason::FlashlessStreamingBoot,
        )))
        .expect("the loopback serves the device state");
        flow.set_recovery_status(
            DeviceRecoveryStatus::AwaitingRecoveryImage,
            RecoveryImageIndex::new(0).expect("the image index 0 fits"),
        )
        .expect("the loopback serves the recovery status");
        server
    }

    /// Reads the register `T` through `RecoveryDeviceServer::dispatch_read`.
    fn read<T: RecoveryRegister>(server: &mut Server) -> T {
        let mut resp = [0u8; MAX_REGISTER_RESPONSE];
        let len = server
            .dispatch_read(T::COMMAND as u8, &mut resp)
            .expect("`CAPABILITIES` cover the register");
        T::parse(&resp[..len]).expect("the response parses as the register")
    }

    #[test]
    fn the_forwards_of_recovery_device_server_change_the_registers_that_dispatch_read_serves_and_the_recovery_flow_takes_the_device_reset_write(
    ) {
        let cell = recovery_mode_server();
        let mut server = cell.borrow_mut();

        server.tick_heartbeat();
        server
            .hw_status_mut()
            .set_hw_status(HwStatusBits::HARDWARE_SOFT_ERROR);
        server.dispatch_write(
            RecoveryCommand::DeviceReset as u8,
            &DeviceReset::agent_write(
                DeviceResetControl::ResetManagement,
                ForcedRecovery::EnterRecoveryMode,
                InterfaceControl::DisableInterfaceMastering,
            ),
            Transport::Smbus,
        );

        let status: DeviceStatus = read(&mut server);
        assert_eq!(status.heartbeat().get(), Heartbeat::ZERO.next().get());
        let mut resp = [0u8; MAX_REGISTER_RESPONSE];
        let len = server
            .dispatch_read(RecoveryCommand::HwStatus as u8, &mut resp)
            .expect("`PROT_CAP` advertises `HW_STATUS`");
        // `HwStatus` holds the fixed fields, and the vendor-specific hardware
        // status follows them, so the response starts with an `HwStatus`.
        let (hw_status, _) = HwStatus::read_from_prefix(&resp[..len])
            .expect("the response holds the fixed fields of `HW_STATUS`");
        assert_eq!(hw_status.hw_status(), HwStatusBits::HARDWARE_SOFT_ERROR);
        drop(server);

        let mut flow = RecoveryFlow::new(FlowLoopback::new(&cell));
        assert_eq!(
            flow.take_reset_request(),
            Ok(Some(ResetRequest {
                control: DeviceResetControl::ResetManagement,
                forced_recovery: ForcedRecovery::EnterRecoveryMode,
            }))
        );
        assert_eq!(flow.take_reset_request(), Ok(None));
    }
}
