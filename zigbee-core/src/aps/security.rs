//! APS layer security services (4.4)
//!
//! Security operations (APS frame encryption, command exchange) are owned by
//! the APSME (`apsme::Apsme`). Higher-level orchestration (transport-key
//! polling, TC link-key exchange) lives in the ZDO Security Manager
//! (`zdo::ZigbeeDevice`).
//! APS layer security services (4.4)
//!
//! Security operations (APS frame encryption, command exchange) are owned by
//! the APSME (`apsme::Apsme`). Higher-level orchestration (transport-key
//! polling, TC link-key exchange) lives in the ZDO Security Manager
//! (`zdo::ZigbeeDevice`).
#![allow(dead_code)]
use zigbee_types::ByteArray;
use zigbee_types::IeeeAddress;
use zigbee_types::ShortAddress;

use crate::aps::frame::command::ConfirmKey;
use crate::aps::frame::command::DeviceStatus;
use crate::aps::frame::command::RemoveDevice;
use crate::aps::frame::command::RequestKey;
use crate::aps::frame::command::RequestKeyType;
use crate::aps::frame::command::SwitchKey;
use crate::aps::frame::command::TransportKey;
use crate::aps::frame::command::TransportKeyType;
use crate::aps::frame::command::UpdateDevice;
use crate::aps::frame::command::VerifyKey;

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum ApsmeIndication {
    TransportKey(ApsmeTransportKeyIndication),
    UpdateDevice(ApsmeUpdateDeviceIndication),
    RemoveDevice(ApsmeRemoveDeviceIndication),
    RequestKey(ApsmeRemoveDeviceIndication),
    SwitchKey(ApsmeSwitchKeyIndication),
    VerifiedKey(ApsmeVerifyKeyIndication),
    ConfirmKey(ApsmeConfirmKeyIndication)
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum ApsmeRequest {
    TransportKey(ApsmeTransportKeyRequest),
    UpdateDevice(ApsmeUpdateDeviceRequest),
    RemoveDevice(ApsmeRemoveDeviceRequest),
    RequestKey(ApsmeRemoveDeviceRequest),
    SwitchKey(ApsmeSwitchKeyRequest),
    VerifiedKey(ApsmeVerifyKeyRequest),
    ConfirmKey(ApsmeConfirmKeyRequest)
}

/// 4.4.2.1 - APSME-TRANSPORT-KEY.request
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct ApsmeTransportKeyRequest {
    pub destination_address: IeeeAddress,
    pub standard_key_type: TransportKeyType,
    pub transport_key_data: ByteArray<16>,
}

impl ApsmeTransportKeyRequest {
    pub fn new(transport: &TransportKey) -> Self {
        todo!()
    }
}

/// 4.4.2.2 - APSME-TRANSPORT-KEY.indication
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct ApsmeTransportKeyIndication {
    pub src_address: IeeeAddress,
    pub standard_key_type: TransportKeyType,
    pub transport_key_data: ByteArray<16>,
}

impl ApsmeTransportKeyIndication {
    pub fn new(transport: &TransportKey, src_ieee: &IeeeAddress) -> Self {
        todo!()
    }
}

/// 4.4.3.1 - APSME-UPDATE-DEVICE.request
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct ApsmeUpdateDeviceRequest {
    pub destination_address: IeeeAddress,
    pub device_address: IeeeAddress,
    pub status: DeviceStatus,
    pub device_short_address: ShortAddress
}

impl ApsmeUpdateDeviceRequest {
    pub fn new(update: &UpdateDevice, destination_address: &IeeeAddress) -> Self {
        Self { 
            destination_address: *destination_address,
            device_address: update.device_address,
            status: update.device_status,
            device_short_address: update.device_short_address
        }
    }
}

/// 4.4.3.2 - APSME-UPDATE-DEVICE.indication
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct ApsmeUpdateDeviceIndication {
    pub src_address: IeeeAddress,
    pub device_address: IeeeAddress,
    pub status: DeviceStatus,
    pub device_short_address: ShortAddress
}

impl ApsmeUpdateDeviceIndication {
    pub fn new(update: &UpdateDevice, src_ieee: &IeeeAddress) -> Self {
        Self { 
            src_address: *src_ieee,
            device_address: update.device_address,
            status: update.device_status,
            device_short_address: update.device_short_address
        }
    }
}

/// 4.4.4.1 - APSME-REMOVE-DEVICE.request
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct ApsmeRemoveDeviceRequest {
    pub parent_address: IeeeAddress,
    pub child_address: IeeeAddress
}

impl ApsmeRemoveDeviceRequest {
    pub fn new(remove: &RemoveDevice) -> Self {
        todo!()
    }
}

/// 4.4.4.2 - APSME-REMOVE-DEVICE.indication
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct ApsmeRemoveDeviceIndication {
    pub src_address: IeeeAddress,
    pub target_address: IeeeAddress
}

impl ApsmeRemoveDeviceIndication {
    pub fn new(remove: &RemoveDevice, src_ieee: &IeeeAddress) -> Self {
        todo!()
    }
}

/// 4.4.5.1 - APSME-REQUEST-KEY.request
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct ApsmeRequestKeyRequest {
    pub destination_address: IeeeAddress,
    pub request_key_type: RequestKeyType,
    pub partner_address: IeeeAddress
}

impl ApsmeRequestKeyRequest {
    pub fn new(request: &RequestKey) -> Self {
        todo!()
    }
}

/// 4.4.5.2 - APSME-REQUEST-KEY.indication
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct ApsmeRequestKeyIndication {
    pub src_address: IeeeAddress,
    pub request_key_type: RequestKeyType,
    pub partner_address: IeeeAddress
}

impl ApsmeRequestKeyIndication {
    pub fn new(request: &RequestKey, src_ieee: &IeeeAddress) -> Self {
        todo!()
    }
}

/// 4.4.6.1 - APSME-SWITCH-KEY.request
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct ApsmeSwitchKeyRequest {
    pub destination_address: IeeeAddress,
    pub key_seq_number: u8
}

impl ApsmeSwitchKeyRequest {
    pub fn new(switch: &SwitchKey, destination_address: &IeeeAddress) -> Self {
        Self {
            destination_address: *destination_address,
            key_seq_number: switch.sequence_number
        }
    }
}

/// 4.4.6.2 - APSME-SWITCH-KEY.indication
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct ApsmeSwitchKeyIndication {
    pub src_address: IeeeAddress,
    pub key_seq_number: u8
}

impl ApsmeSwitchKeyIndication {
    pub fn new(switch: &SwitchKey, src_ieee: &IeeeAddress) -> Self {
        Self {
            src_address: *src_ieee,
            key_seq_number: switch.sequence_number,
        }
    }
}

/// 4.4.7.1 - APSME-VERIFY-KEY.request
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct ApsmeVerifyKeyRequest {
    pub destination_address: IeeeAddress,
    pub standard_key_type: u8
}

impl ApsmeVerifyKeyRequest {
    pub fn new(verify: &VerifyKey) -> Self {
        todo!()
    }
}

/// 4.4.7.2 - APSME-VERIFY-KEY.indication
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct ApsmeVerifyKeyIndication {
    pub src_address: IeeeAddress,
    pub standard_key_type: u8,
    pub received_initiator_hash_value: ByteArray<16>
}

impl ApsmeVerifyKeyIndication {
    pub fn new(verify: &VerifyKey, src_ieee: &IeeeAddress, initiator_hash_value: ByteArray<16>) -> Self {
        todo!()
    }
}

/// 4.4.8.1 - APSME-CONFIRM-KEY.request
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct ApsmeConfirmKeyRequest {
    pub destination_address: IeeeAddress,
    pub status: u8,
    pub key_type: u8,
}

impl ApsmeConfirmKeyRequest {
    pub fn new(confirm: &ConfirmKey) -> Self {
        Self { 
            destination_address: confirm.destination_address,
            status: confirm.status,
            key_type: confirm.key_type
        }
    }
}

/// 4.4.8.2 - APSME-CONFIRM-KEY.indication
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct ApsmeConfirmKeyIndication {
    pub src_address: IeeeAddress,
    pub status: u8,
    pub key_type: u8,
}

impl ApsmeConfirmKeyIndication {
    pub fn new(confirm: &ConfirmKey, src_ieee: &IeeeAddress) -> Self {
        Self { 
            src_address: *src_ieee,
            status: confirm.status,
            key_type: confirm.key_type
        }
    }
}
