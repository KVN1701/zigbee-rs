use zigbee_macros::impl_byte;
use zigbee_types::IeeeAddress;

impl_byte! {
    // Remove Device Command Frame
    // 4.4.10.3
    // Figure 4-12
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    #[cfg_attr(feature = "defmt", derive(defmt::Format))]
    pub struct RemoveDevice {
        // Target address of the device to be removed
        pub target_address: IeeeAddress
    }
}
