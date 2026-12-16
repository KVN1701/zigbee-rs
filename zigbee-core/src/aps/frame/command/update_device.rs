use zigbee_macros::impl_byte;
use zigbee_types::IeeeAddress;
use zigbee_types::ShortAddress;

impl_byte! {
    // Device Update Command Frame
    // 4.4.10.2
    // Figure 4-11
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    #[cfg_attr(feature = "defmt", derive(defmt::Format))]
    pub struct UpdateDevice {
        // IEEE-Adress of the device whose status is being updated
        pub device_address: IeeeAddress,
        // Short-Address of the device whose status is being updated
        pub device_short_address: ShortAddress,
        // Status parameter, 1 Byte
        pub device_status: DeviceStatus
    }
}

impl_byte! {
    #[tag(u8)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    #[cfg_attr(feature = "defmt", derive(defmt::Format))]
    // Table 4-14
    // Legal range 0x00 - 0x07
    // 0x04 - 0x07 reserved
    pub enum DeviceStatus {
        SecuredRejoin = 0x00,
        UnsecuredJoin = 0x01,
        Left = 0x02,
        TrustCenterRejoin = 0x03,

        #[fallback = true]
        Reserved(u8)
    }
}


impl From<u8> for DeviceStatus {
    fn from(value: u8) -> Self {
        match value {
            0x00 => Self::SecuredRejoin,
            0x01 => Self::UnsecuredJoin,
            0x02 => Self::Left,
            0x03 => Self::TrustCenterRejoin,
            _  => Self::Reserved(value),
        }
    }
}