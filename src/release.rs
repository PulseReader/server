use std::{
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::Duration,
};

const SETTLE: Duration = Duration::from_millis(500);

#[cfg(target_os = "macos")]
unsafe extern "C" {
    fn malloc_zone_pressure_relief(zone: *mut std::ffi::c_void, goal: usize) -> usize;
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
unsafe extern "C" {
    fn malloc_trim(pad: usize) -> std::ffi::c_int;
}

fn give_back() {
    #[cfg(target_os = "macos")]
    unsafe {
        malloc_zone_pressure_relief(std::ptr::null_mut(), 0);
    }
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    unsafe {
        malloc_trim(0);
    }
}

pub(crate) fn freed_memory() {
    static WAITING: AtomicBool = AtomicBool::new(false);
    if WAITING.swap(true, Ordering::AcqRel) {
        return;
    }
    thread::spawn(|| {
        thread::sleep(SETTLE);
        WAITING.store(false, Ordering::Release);
        give_back();
    });
}
