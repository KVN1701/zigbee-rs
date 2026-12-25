//! Handles the Indications issued in APSME (4.4).

use embedded_hal_async::delay::DelayNs;
use zigbee_mac::mlme::Mlme;
use zigbee_types::ByteArray;
use zigbee_types::IeeeAddress;

use crate::apl::descriptors;
use crate::aps::aib;
use crate::aps::aib::DeviceKeyPairDescriptor;
use crate::aps::aib::KeyAttribute;
use crate::aps::aib::KeyAttribute::VerifiedKey;
use crate::aps::aib::LinkKeyType;
use crate::aps::apsme;
use crate::aps::frame::command::StandardNetworkKeyDescriptor;
use crate::aps::frame::command::TransportKey;
use crate::aps::frame::command::VerifyKey;
use crate::aps::security::ApsmeConfirmKeyIndication;
use crate::aps::security::ApsmeIndication;
use crate::aps::security::ApsmeRemoveDeviceIndication;
use crate::aps::security::ApsmeRequest;
use crate::aps::security::ApsmeTransportKeyIndication;
use crate::aps::security::ApsmeTransportKeyRequest;
use crate::aps::security::ApsmeUpdateDeviceIndication;
use crate::aps::security::ApsmeVerifyKeyRequest;
use crate::nwk::nib;
use crate::nwk::nib::DeviceType;
use crate::nwk::nib::NetworkSecurityMaterialDescriptor;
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
                            key_attributes: KeyAttribute::ProvisionalKey,
                            link_key: ByteArray(crate::security::TRUST_CENTER_LINK_KEY),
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
                            transport_key_data: TransportKey::StandardNetworkKey(StandardNetworkKeyDescriptor {
                                key: descriptor.key,
                                sequence_number: descriptor.key_seq_number,
                                destination_address: update.device_address,
                                source_address: update.src_address
                            }),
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

    fn handle_transport_key_indication(&self, transport: ApsmeTransportKeyIndication) -> Result<(), NetworkError> {
        let aib = aib::get_ref();
        let nib = self.nlme().nib();
        let from_trust_center = *aib.trust_center_address() == transport.src_address;

        match transport.transport_key_data {
            TransportKey::StandardNetworkKey(descriptor) => {
                if !from_trust_center {
                    defmt_or_log::trace!("[ZDO] StandardNetworkKey not from Trust Center (ignored)");
                    return Ok(());
                }

                if nib.security_material_set().is_empty() {
                    defmt_or_log::warn!("[ZDO] Illegal StandardNetworkKey state. No key available");
                    return Err(NetworkError::SecurityError(crate::security::SecurityError::InvalidKey));
                }
                
                apsme::install_alternate_network_key(nib, &descriptor); 
                Ok(())
            },
            TransportKey::TrustCenterLinkKey(descriptor) => {
                let tc_address = *aib.trust_center_address();
                let local_address = *nib.ieee_address();

                if !from_trust_center {
                    defmt_or_log::trace!(
                        "[ZDO] TrustCenterLinkKey not from Trust Center (ignored)"
                    );
                    return Ok(());
                }

                if descriptor.destination_address != local_address {
                    defmt_or_log::warn!(
                        "[ZDO] TrustCenterLinkKey not addressed to this device"
                    );
                    return Ok(());
                }

                let old_entry = aib
                    .device_key_pair_set()
                    .iter()
                    .find(|d| d.device_address == tc_address)
                    .cloned();

                let Some(old_entry) = old_entry else {
                    defmt_or_log::error!("[ZDO] No existing Trust Center key pair found");
                    return Ok(());
                };

                if old_entry.link_key == descriptor.key {
                    defmt_or_log::warn!(
                        "[ZDO] Received Trust Center Link Key is identical to existing key"
                    );
                    return Ok(());
                }

                aib.update_device_key_pair_set(|keypair_set| {
                    if let Some(pair) = keypair_set
                        .iter_mut()
                        .find(|d| d.device_address == tc_address)
                    {
                        pair.key_attributes = KeyAttribute::UnverifiedKey;
                        pair.link_key = descriptor.key;
                        pair.outgoing_frame_counter = 0;
                        pair.incoming_frame_counter = 0;
                        pair.link_key_type = LinkKeyType::UniqueLinkKey;
                    }
                });

                self.issue_apsme_request(
                    ApsmeRequest::VerifyKey(
                        ApsmeVerifyKeyRequest {
                            destination_address: tc_address,
                            standard_key_type: transport.transport_key_data.tag(),
                        }
                    )
                );

                Ok(())
            },
            TransportKey::ApplicationLinkKey(descriptor) => {
                // 4.6.3.5.1
                if !from_trust_center {
                    defmt_or_log::trace!("[ZDO] ApplicationLinkKey not from Trust Center (ignored)");
                    return Ok(());
                }

                let mut stored = true;
                aib.update_device_key_pair_set(|keypair_set| {
                    if let Some(pair) = keypair_set.iter_mut().find(|d| {
                        d.device_address == descriptor.partner_address
                    }) {
                        // if key is the same keep Frame Counter
                        if pair.link_key != descriptor.key {
                            pair.link_key = descriptor.key;
                            pair.incoming_frame_counter = 0;
                            pair.incoming_frame_counter = 0;
                        }
                        pair.key_attributes = KeyAttribute::VerifiedKey;
                        pair.link_key_type = LinkKeyType::UniqueLinkKey;
                    }
                    else {
                        stored = keypair_set
                            .push(DeviceKeyPairDescriptor {
                                device_address: descriptor.partner_address,
                                key_attributes: KeyAttribute::VerifiedKey,
                                link_key: descriptor.key,
                                outgoing_frame_counter: 0,
                                incoming_frame_counter: 0,
                                link_key_type: LinkKeyType::UniqueLinkKey
                            }).is_ok();
                    }
                });
                if !stored {
                    defmt_or_log::warn!("[ZDO] key pair table full");
                    return Err(NetworkError::SecurityError(crate::security::SecurityError::Unspecified));
                }

                Ok(())
            },
            TransportKey::Reserved(_) => {
                defmt_or_log::trace!("[ZDO] reserved value for TransportKey (ignored)");
                Ok(())
            }
        }   
    }

    fn handle_confirm_key_indication(&self, confirm: ApsmeConfirmKeyIndication) -> Result<(), NetworkError> {
        let aib = aib::get_ref();
        let nib = self.nlme().nib();
        let tc_ieee = *aib.trust_center_address();
        
        // 4.4.8.2.3
        // 2. local device is Trust Center => no further processing
        if *nib.ieee_address() == tc_ieee {
            defmt_or_log::trace!("[ZDO] confirm key; local device is trust center (ignored)");
            return Ok(());
        }

        // 3. Status parameter not equal to 0x00 (Success) => no further processing
        if confirm.status != 0x00 {
            defmt_or_log::trace!("[ZDO] confirm key status not successful (ignored)");
            return Ok(());
        }
        
        // 4. StandardKeyType paramter is not equal to 0x04 (TC Link Key) => no further processing
        if confirm.key_type != 0x04 {
            defmt_or_log::trace!("[ZDO] confirm key type not TC Link Key (ignored)");
            return Ok(());
        }
        
        // 5. Distributed security network => no further processing
        if tc_ieee == IeeeAddress(0xFFFFFFFFFFFFFFFF) {
            defmt_or_log::trace!("[ZDO] confirm key; Distributed security network (ignored)");
            return Ok(());
        }

        // 6. not from trust center
        if tc_ieee != confirm.src_address {
            defmt_or_log::trace!("[ZDO] confirm key not from trust center (ignored)");
            return Ok(());
        }

        // 7. + 8. + 9. find the key and set key attributes to verified
        aib.update_device_key_pair_set(|key_set| {
            key_set
                .iter_mut()
                .find(|d| d.device_address == tc_ieee)
                .map(|d| {
                    d.key_attributes = KeyAttribute::VerifiedKey;
                    d.incoming_frame_counter = 0;
                });
        });
        
        Ok(())
    }
}