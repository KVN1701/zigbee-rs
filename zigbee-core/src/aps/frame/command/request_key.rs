use zigbee_macros::impl_byte;
use zigbee_types::ByteArray;
use zigbee_types::IeeeAddress;

impl_byte! {
    #[tag(u8)]
    /// Request Key Command Frame
    /// Table 4-19
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    #[cfg_attr(feature = "defmt", derive(defmt::Format))]
    pub enum RequestKey {
        #[tag_value = 0x02]
        ApplicationLinkKey(IeeeAddress),
        TrustCenterLinkKey = 0x04,
        #[fallback = true]
        Reserved(u8),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[repr(u8)]
pub enum RequestKeyType {
    ApplicationLinkKey = 0x02,
    TrustCenterLinkKey = 0x04,
    Reserved(u8)
}

impl RequestKey {
    pub fn key_type(&self) -> RequestKeyType {
        match self {
            RequestKey::ApplicationLinkKey(_) => RequestKeyType::ApplicationLinkKey,
            RequestKey::TrustCenterLinkKey => RequestKeyType::TrustCenterLinkKey,
            RequestKey::Reserved(value) => RequestKeyType::Reserved(*value),
        }
    }
}

