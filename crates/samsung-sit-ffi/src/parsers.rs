//! Response/indication parsers -- one C entry point per parsed message. Each
//! takes the raw frame bytes (`data`/`len`) and fills a caller-provided
//! out-struct.

use samsung_sit::{self as sit, SitError};

use crate::{
    in_slice, status_from_err, SamsungSitCarrierSimInfo, SamsungSitCellInfoLte, SamsungSitDataCall,
    SamsungSitOperator, SamsungSitRadioState, SamsungSitRegistration, SamsungSitSignal,
    SamsungSitSimSlotStatus, SamsungSitSimStatus, SamsungSitStatus,
};

/// Run parser `f` over `data`/`len` and write `U::from(result)` into `out`.
unsafe fn fill<T, U: From<T>>(
    data: *const u8,
    len: usize,
    out: *mut U,
    f: impl FnOnce(&[u8]) -> Result<T, SitError>,
) -> SamsungSitStatus {
    if out.is_null() {
        return SamsungSitStatus::NullPointer;
    }
    let buf = match in_slice(data, len) {
        Ok(b) => b,
        Err(s) => return s,
    };
    match f(buf) {
        Ok(v) => {
            out.write(U::from(v));
            SamsungSitStatus::Ok
        }
        Err(e) => status_from_err(&e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn samsung_sit_parse_radio_state(
    data: *const u8,
    len: usize,
    out_state: *mut SamsungSitRadioState,
) -> SamsungSitStatus {
    fill(data, len, out_state, sit::parse_radio_state)
}

#[no_mangle]
pub unsafe extern "C" fn samsung_sit_parse_sim_status(
    data: *const u8,
    len: usize,
    out: *mut SamsungSitSimStatus,
) -> SamsungSitStatus {
    fill(data, len, out, sit::parse_sim_status)
}

#[no_mangle]
pub unsafe extern "C" fn samsung_sit_parse_registration(
    data: *const u8,
    len: usize,
    out: *mut SamsungSitRegistration,
) -> SamsungSitStatus {
    fill(data, len, out, sit::parse_registration)
}

#[no_mangle]
pub unsafe extern "C" fn samsung_sit_parse_operator(
    data: *const u8,
    len: usize,
    out: *mut SamsungSitOperator,
) -> SamsungSitStatus {
    fill(data, len, out, sit::parse_operator)
}

#[no_mangle]
pub unsafe extern "C" fn samsung_sit_parse_signal(
    data: *const u8,
    len: usize,
    out: *mut SamsungSitSignal,
) -> SamsungSitStatus {
    fill(data, len, out, sit::parse_signal)
}

/// Accepts both `SETUP_DATA_CALL` (0x0600) and `DATA_CALL_LIST_CHANGED` (0x0604),
/// returning only the first (default) call of the message.
///
/// TODO: remove once the ModemManager plugin routes every data-call message
/// through [`samsung_sit_parse_data_call_list`] (it drops all but the first
/// call, which is wrong for a `DATA_CALL_LIST_CHANGED` carrying several PDNs).
#[no_mangle]
pub unsafe extern "C" fn samsung_sit_parse_data_call(
    data: *const u8,
    len: usize,
    out: *mut SamsungSitDataCall,
) -> SamsungSitStatus {
    fill(data, len, out, sit::parse_data_call)
}

#[no_mangle]
pub unsafe extern "C" fn samsung_sit_parse_carrier_sim_info(
    data: *const u8,
    len: usize,
    out: *mut SamsungSitCarrierSimInfo,
) -> SamsungSitStatus {
    fill(data, len, out, sit::parse_carrier_sim_info)
}

#[no_mangle]
pub unsafe extern "C" fn samsung_sit_parse_sim_slot_status(
    data: *const u8,
    len: usize,
    out: *mut SamsungSitSimSlotStatus,
) -> SamsungSitStatus {
    fill(data, len, out, sit::parse_sim_slot_status)
}

/// Parse the cell-info list into a heap array of `*out_count` LTE records
/// (`*out_cells`), freed with [`samsung_sit_cell_info_list_free`]. An empty list
/// yields a null pointer and a zero count.
#[no_mangle]
pub unsafe extern "C" fn samsung_sit_parse_cell_info_list(
    data: *const u8,
    len: usize,
    out_cells: *mut *mut SamsungSitCellInfoLte,
    out_count: *mut usize,
) -> SamsungSitStatus {
    if out_cells.is_null() || out_count.is_null() {
        return SamsungSitStatus::NullPointer;
    }
    let buf = match in_slice(data, len) {
        Ok(b) => b,
        Err(s) => return s,
    };
    match sit::parse_cell_info_list(buf) {
        Ok(cells) => {
            let converted: Vec<SamsungSitCellInfoLte> = cells.into_iter().map(Into::into).collect();
            let n = converted.len();
            if n == 0 {
                out_cells.write(core::ptr::null_mut());
                out_count.write(0);
                return SamsungSitStatus::Ok;
            }
            let ptr = Box::into_raw(converted.into_boxed_slice()).cast::<SamsungSitCellInfoLte>();
            out_cells.write(ptr);
            out_count.write(n);
            SamsungSitStatus::Ok
        }
        Err(e) => status_from_err(&e),
    }
}

/// Free an array returned by [`samsung_sit_parse_cell_info_list`].
#[no_mangle]
pub unsafe extern "C" fn samsung_sit_cell_info_list_free(
    ptr: *mut SamsungSitCellInfoLte,
    count: usize,
) {
    if ptr.is_null() || count == 0 {
        return;
    }
    drop(Box::from_raw(core::ptr::slice_from_raw_parts_mut(
        ptr, count,
    )));
}

/// Parse a `SETUP_DATA_CALL` (0x0600) response or `DATA_CALL_LIST_CHANGED`
/// (0x0604) indication into a heap array of `*out_count` calls (`*out_calls`),
/// freed with [`samsung_sit_data_call_list_free`]. A `DATA_CALL_LIST_CHANGED`
/// may carry several PDNs (default + IMS/tethering); an empty list yields a null
/// pointer and a zero count.
#[no_mangle]
pub unsafe extern "C" fn samsung_sit_parse_data_call_list(
    data: *const u8,
    len: usize,
    out_calls: *mut *mut SamsungSitDataCall,
    out_count: *mut usize,
) -> SamsungSitStatus {
    if out_calls.is_null() || out_count.is_null() {
        return SamsungSitStatus::NullPointer;
    }
    let buf = match in_slice(data, len) {
        Ok(b) => b,
        Err(s) => return s,
    };
    match sit::parse_data_call_list(buf) {
        Ok(calls) => {
            let converted: Vec<SamsungSitDataCall> = calls.into_iter().map(Into::into).collect();
            let n = converted.len();
            if n == 0 {
                out_calls.write(core::ptr::null_mut());
                out_count.write(0);
                return SamsungSitStatus::Ok;
            }
            let ptr = Box::into_raw(converted.into_boxed_slice()).cast::<SamsungSitDataCall>();
            out_calls.write(ptr);
            out_count.write(n);
            SamsungSitStatus::Ok
        }
        Err(e) => status_from_err(&e),
    }
}

/// Free an array returned by [`samsung_sit_parse_data_call_list`].
#[no_mangle]
pub unsafe extern "C" fn samsung_sit_data_call_list_free(
    ptr: *mut SamsungSitDataCall,
    count: usize,
) {
    if ptr.is_null() || count == 0 {
        return;
    }
    drop(Box::from_raw(core::ptr::slice_from_raw_parts_mut(
        ptr, count,
    )));
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::MaybeUninit;

    #[test]
    fn build_query_roundtrip() {
        let mut ptr: *mut u8 = core::ptr::null_mut();
        let mut len = 0usize;
        let st =
            unsafe { crate::builders::samsung_sit_build_get_data_call_list(5, &mut ptr, &mut len) };
        assert_eq!(st, SamsungSitStatus::Ok);
        assert_eq!(len, 12);
        assert!(!ptr.is_null());
        unsafe { crate::samsung_sit_buf_free(ptr, len) };
    }

    #[test]
    fn parse_sim_status_fills_struct() {
        let mut f = [0u8; 18];
        f[..8].copy_from_slice(&[1, 0, 0, 2, 18, 0, 1, 0]); // 0x0200 response
        f[12..18].copy_from_slice(&[1, 3, 2, 2, 5, 2]);
        let mut out = MaybeUninit::<SamsungSitSimStatus>::uninit();
        let st = unsafe { samsung_sit_parse_sim_status(f.as_ptr(), f.len(), out.as_mut_ptr()) };
        assert_eq!(st, SamsungSitStatus::Ok);
        let s = unsafe { out.assume_init() };
        assert_eq!(s.present, 1);
        assert_eq!(s.app_count, 2);
    }

    #[test]
    fn parse_data_call_exposes_both_families() {
        // IPv4v6 setup-data-call response (item at frame + 0x0c).
        let mut f = [0u8; 304];
        f[..8].copy_from_slice(&[1, 0, 0, 6, 0x30, 0x01, 1, 0]);
        f[14] = 1; // cid
        f[15] = 1; // active
        f[16] = 3; // addr_type = v4v6
        f[17..21].copy_from_slice(&[10, 20, 30, 40]);
        f[21..37].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        f[139..143].copy_from_slice(&1428u32.to_le_bytes());

        let mut out = MaybeUninit::<SamsungSitDataCall>::uninit();
        let st = unsafe { samsung_sit_parse_data_call(f.as_ptr(), f.len(), out.as_mut_ptr()) };
        assert_eq!(st, SamsungSitStatus::Ok);
        let dc = unsafe { out.assume_init() };
        assert_eq!(dc.cid, 1);
        assert_eq!(dc.active, 1);
        assert_eq!(dc.address.has_v4, 1);
        assert_eq!(dc.address.v4, [10, 20, 30, 40]);
        assert_eq!(dc.address.has_v6, 1);
        assert_eq!(dc.mtu, 1428);
    }

    #[test]
    fn null_out_is_rejected() {
        let f = [1u8, 0, 0, 2, 18, 0, 1, 0];
        let st =
            unsafe { samsung_sit_parse_sim_status(f.as_ptr(), f.len(), core::ptr::null_mut()) };
        assert_eq!(st, SamsungSitStatus::NullPointer);
    }

    #[test]
    fn wrong_message_sets_last_error() {
        // A radio-state indication handed to the sim-status parser.
        let f = [2u8, 0, 2, 8, 12, 0, 0, 0, 2, 0, 0, 0];
        let mut out = MaybeUninit::<SamsungSitSimStatus>::uninit();
        let st = unsafe { samsung_sit_parse_sim_status(f.as_ptr(), f.len(), out.as_mut_ptr()) };
        assert_eq!(st, SamsungSitStatus::UnexpectedMessage);
        let msg = crate::samsung_sit_last_error_message();
        assert!(!msg.is_null());
    }
}
