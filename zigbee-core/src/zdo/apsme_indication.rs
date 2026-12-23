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
use crate::aps::security::ApsmeRemoveDeviceIndication;
use crate::aps::security::ApsmeRequest;
use crate::aps::security::ApsmeTransportKeyRequest;
use crate::aps::security::ApsmeUpdateDeviceIndication;
use crate::nwk::nib;
use crate::nwk::nib::DeviceType;
use crate::nwk::nib::relationship;
use crate::nwk::nlme::NetworkError;
use crate::nwk::nlme::management::NlmeLeaveRequest;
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
            DeviceStatus::SecuredRejoin => {
                // 4.6.3.3.1 Secure Rejoin
                //
                // The device has successfully rejoined using the active
                // network key. No additional authorization or network key
                // transport is required here.
                //
                // The APSME-UPDATE-DEVICE.indication only informs us about
                // the status change.

                defmt_or_log::trace!(
                    "[APS] device secured rejoin: {:?}",
                    update.device_address
                );

                Ok(())
            },
            DeviceStatus::UnsecuredJoin => {
                // 4.7.3.1 Allowing Devices to Join
                // TODO: introduce Trust Center Policies
                // if allowJoins false
                // ...
                // if useWhitelist true
                // ...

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
                            link_key_type: LinkKeyType::GlobalLinkKey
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
            DeviceStatus::Left => {
                // Device left the network.
                // No action described in the specification
                defmt_or_log::trace!("[ZDO] Device with address: {:?} left the network", update.device_address);
                Ok(())
            },
            DeviceStatus::TrustCenterRejoin => {
                // TODO:
                // 1. Find the device in apsDeviceKeyPairSet.
                //
                // 2. Require:
                //      link_key_type == LinkKeyType::UniqueLinkKey
                //
                // 3. Evaluate Trust Center Policies.
                //
                // 4. If authorized:
                //      Send the active Network Key using
                //      APSME-TRANSPORT-KEY.request,
                //      protected by the device-specific Link Key.
                //
                // 5. If no suitable key exists or authorization fails:
                //      Reject using APSME-REMOVE-DEVICE.request.
                Ok(())
            },
            DeviceStatus::Reserved(_) => {
                defmt_or_log::trace!("[ZDO] device status reserved value (ignored)");
                Ok(())
            },
        }
    }

    // 4.6.3.6.2 Handles the APSME-REMOVE-DEVICE.indication
    async fn handle_remove_device_indication(&self, remove: ApsmeRemoveDeviceIndication) -> Result<(), NetworkError> {
        if remove.target_address == *self.nlme().nib().ieee_address() {
            self.leave_network(false).await;
        }
        else if self.nlme().nib().neighbor_table().iter().any(|neighbor|
            remove.target_address == neighbor.extended_address && neighbor.relationship == relationship::CHILD
        ) {
            self.nlme().leave(NlmeLeaveRequest {
                device_address: Some(remove.target_address),
                remove_children: false,
                rejoin: false,
            }).await;
        }
        else {
            defmt_or_log::trace!("[ZDO] ignoring APSME-REMOVE-DEVICE.indication as target is neither this device nor one of its children")
        }
        Ok(())
    }
}