//! Handles the Indications issued in APSME (4.4).

use embedded_hal_async::delay::DelayNs;
use zigbee_mac::mlme::Mlme;
use zigbee_types::ByteArray;

use crate::aps::aib;
use crate::aps::aib::DeviceKeyPairDescriptor;
use crate::aps::aib::KeyAttribute;
use crate::aps::aib::LinkKeyType;
use crate::aps::frame::command::TransportKeyType::StandardNetworkKey;
use crate::aps::security::ApsmeIndication;
use crate::aps::security::ApsmeRequest;
use crate::aps::security::ApsmeTransportKeyRequest;
use crate::aps::security::ApsmeUpdateDeviceIndication;
use crate::nwk::nib;
use crate::nwk::nlme::NetworkError;
use crate::zdo::ZigbeeDevice;
use crate::aps::frame::command::DeviceStatus;

impl<M: Mlme, D: DelayNs + Clone> ZigbeeDevice<M, D> {
    pub(crate) fn handle_apsme_indication(&self, indication: ApsmeIndication) -> Result<(), NetworkError> {
        match indication {
            ApsmeIndication::TransportKey(indication) => todo!(),
            ApsmeIndication::UpdateDevice(indication) => self.handle_update_device_indication(indication),
            ApsmeIndication::RemoveDevice(indication) => todo!(),
            ApsmeIndication::RequestKey(indication) => todo!(),
            ApsmeIndication::SwitchKey(indication) => todo!(),
            ApsmeIndication::VerifiedKey(indication) => todo!(),
            ApsmeIndication::ConfirmKey(indication) => todo!(),
        }
    }

    fn issue_apsme_request(&self, request: ApsmeRequest) {
        todo!()
    }

    fn handle_update_device_indication(&self, update: ApsmeUpdateDeviceIndication) -> Result<(), NetworkError> {
        match update.status {
            DeviceStatus::SecuredRejoin => todo!(),
            DeviceStatus::UnsecuredJoin => {
                // 4.7.3.1 Allowing Devices to Join
                // TODO: introduce Trust Center Policies
                // allowJoins false
                // useWhitelist true

                // Device has been authorized for admission
                aib::get_ref().update_device_key_pair_set(|key_set| {
                    if key_set
                        .iter_mut()
                        .find(|pair| 
                            pair.device_address == update.device_address)
                        .is_none()
                    {
                        // create a new entry according to 4.7.3.1
                        let _ = key_set.push(DeviceKeyPairDescriptor {
                            device_address: update.device_address,
                            key_attributes: KeyAttribute::UnverifiedKey,
                            link_key: ByteArray([
                                0x5a, 0x69, 0x67, 0x42,
                                0x65, 0x65, 0x41, 0x6c,
                                0x6c, 0x69, 0x61, 0x6e,
                                0x63, 0x65, 0x30, 0x39,
                            ]),
                            outgoing_frame_counter: 0,
                            incoming_frame_counter: 0,
                            link_key_type: LinkKeyType::UniqueLinkKey
                        });
                    };
                });
                let nib = self.nlme().nib();
                if let Some(descriptor) = nib
                    .security_material_set()
                    .iter()
                    .find(|d|
                        d.key_seq_number == nib.active_key_seq_number()) 
                {
                    self.issue_apsme_request(
                        ApsmeRequest::TransportKey(ApsmeTransportKeyRequest {
                            destination_address: update.device_address,
                            standard_key_type: StandardNetworkKey,
                            transport_key_data: descriptor.key,
                    }));
                } else {
                    defmt_or_log::warn!("[ZDO] no active network security key found!");
                    return Err(NetworkError::SecurityError(crate::security::SecurityError::Unspecified));
                };
                Ok(())
            },
            DeviceStatus::Left => todo!(),
            DeviceStatus::TrustCenterRejoin => todo!(),
            DeviceStatus::Reserved(_) => {
                defmt_or_log::trace!("[ZDO] device status reserved value (ignored)");
                return Ok(());
            },
        }
    }
}