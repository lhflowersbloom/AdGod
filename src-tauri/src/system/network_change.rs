use std::sync::atomic::{AtomicBool, Ordering};
use windows::Win32::Foundation::HANDLE;
use windows::Win32::NetworkManagement::IpHelper::{
    CancelMibChangeNotify2, NotifyIpInterfaceChange, NotifyUnicastIpAddressChange,
    MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE, MIB_UNICASTIPADDRESS_ROW,
};
use windows::Win32::Networking::WinSock::AF_UNSPEC;

// IP Helper can call from arbitrary system threads. Coalesce event bursts and
// perform all application work on the existing network watcher instead.
static CHANGED: AtomicBool = AtomicBool::new(false);

unsafe extern "system" fn interface_changed(
    _: *const core::ffi::c_void,
    _: *const MIB_IPINTERFACE_ROW,
    _: MIB_NOTIFICATION_TYPE,
) {
    CHANGED.store(true, Ordering::Relaxed);
}

unsafe extern "system" fn address_changed(
    _: *const core::ffi::c_void,
    _: *const MIB_UNICASTIPADDRESS_ROW,
    _: MIB_NOTIFICATION_TYPE,
) {
    CHANGED.store(true, Ordering::Relaxed);
}

pub struct Watcher([HANDLE; 2]);

impl Watcher {
    pub fn register() -> Self {
        let mut handles = [HANDLE::default(); 2];
        // No borrowed context: the callbacks touch only the static flag.
        unsafe {
            let results = [
                NotifyIpInterfaceChange(
                    AF_UNSPEC,
                    Some(interface_changed),
                    None,
                    false,
                    &mut handles[0],
                ),
                NotifyUnicastIpAddressChange(
                    AF_UNSPEC,
                    Some(address_changed),
                    None,
                    false,
                    &mut handles[1],
                ),
            ];
            for (handle, result) in handles.iter_mut().zip(results) {
                if result.is_err() {
                    *handle = HANDLE::default();
                    tracing::warn!("Network change registration failed: {result:?}");
                }
            }
        }
        Self(handles)
    }
}

impl Drop for Watcher {
    fn drop(&mut self) {
        for handle in self.0 {
            if !handle.is_invalid() {
                unsafe {
                    let _ = CancelMibChangeNotify2(handle);
                }
            }
        }
    }
}

pub fn take_change() -> bool {
    CHANGED.swap(false, Ordering::Relaxed)
}
