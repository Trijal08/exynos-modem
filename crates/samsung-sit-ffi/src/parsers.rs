//! Response/indication parsers -- one C entry point per parsed message. Each
//! takes the raw frame bytes (`data`/`len`) and fills a caller-provided
//! out-struct.

use samsung_sit::{self as sit, SitError};

use crate::{
    in_slice, status_from_err, SamsungSitBaseBandVersion, SamsungSitCall, SamsungSitCarrierSimInfo, SamsungSitCellInfoLte,
    SamsungSitCellInfoNr, SamsungSitDataCall, SamsungSitFileControlParameters,
    SamsungSitNetworkGenerations, SamsungSitNetworkSelectionMode, SamsungSitNitzTime,
    SamsungSitOperator, SamsungSitRadioState,
    SamsungSitRegistration, SamsungSitRegistrationFailure, SamsungSitScannedNetwork,
    SamsungSitSignal, SamsungSitSimIoResponse, SamsungSitSimSlotStatus, SamsungSitSimStatus,
    SamsungSitManualBandMode,
    SamsungSitSmsDeliver, SamsungSitStatus, SamsungSitStructVersions,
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

/// Parse a `GET_RC_NETWORK_TYPE` (0x0718) response: the generations the modem
/// has, as opposed to the ones it is currently allowed to use.
#[no_mangle]
pub unsafe extern "C" fn samsung_sit_parse_radio_capability(
    data: *const u8,
    len: usize,
    out: *mut SamsungSitNetworkGenerations,
) -> SamsungSitStatus {
    fill(data, len, out, sit::parse_radio_capability)
}

/// Parse a `GET_BASE_BAND_VERSION` (0x0901) response. Fields the CP does not
/// report come back as empty strings rather than as an error.
#[no_mangle]
pub unsafe extern "C" fn samsung_sit_parse_base_band_version(
    data: *const u8,
    len: usize,
    out: *mut SamsungSitBaseBandVersion,
) -> SamsungSitStatus {
    fill(data, len, out, sit::parse_base_band_version)
}

/// Parse a `GET_MANUAL_BAND_MODE` (0x0730) response into the per-RAT band lists
/// and the payload the setters build a request from.
#[no_mangle]
pub unsafe extern "C" fn samsung_sit_parse_manual_band_mode(
    data: *const u8,
    len: usize,
    out: *mut SamsungSitManualBandMode,
) -> SamsungSitStatus {
    fill(data, len, out, sit::parse_manual_band_mode)
}

/// Parse a `SET_DEVICE_INFO` (0x0922) response: the struct versions the CP
/// announces for cell-info, cell-identity and signal-strength.
#[no_mangle]
pub unsafe extern "C" fn samsung_sit_parse_struct_versions(
    data: *const u8,
    len: usize,
    out: *mut SamsungSitStructVersions,
) -> SamsungSitStatus {
    fill(data, len, out, sit::parse_struct_versions)
}

/// Parse a `QUERY_NETWORK_SELECTION_MODE` (0x0703) response: whether the CP is
/// choosing a network by itself or has been pinned to one.
#[no_mangle]
pub unsafe extern "C" fn samsung_sit_parse_network_selection_mode(
    data: *const u8,
    len: usize,
    out_mode: *mut SamsungSitNetworkSelectionMode,
) -> SamsungSitStatus {
    fill(data, len, out_mode, sit::parse_network_selection_mode)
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

/// Parse a delivered SMS, from either transport's indication.
#[no_mangle]
pub unsafe extern "C" fn samsung_sit_parse_new_sms(
    data: *const u8,
    len: usize,
    out: *mut SamsungSitSmsDeliver,
) -> SamsungSitStatus {
    fill(data, len, out, sit::parse_new_sms)
}

/// Parse the reply to any send request into the CP's message reference.
#[no_mangle]
pub unsafe extern "C" fn samsung_sit_parse_send_sms_result(
    data: *const u8,
    len: usize,
    out_reference: *mut u32,
) -> SamsungSitStatus {
    fill(data, len, out_reference, sit::parse_send_sms_result)
}

/// Parse a `NEW_BROADCAST_SMS` (0x0110) indication into `out`/`out_len`, which
/// must have room for SAMSUNG_SIT_MAX_CBS_PAGE bytes.
///
/// The page is a TS 23.041 CBS message, handed over untouched. A page longer
/// than the buffer is an error rather than a truncation: half an emergency
/// alert is worse than none.
#[no_mangle]
pub unsafe extern "C" fn samsung_sit_parse_new_broadcast_sms(
    data: *const u8,
    len: usize,
    out: *mut u8,
    out_len: *mut usize,
) -> SamsungSitStatus {
    if out.is_null() || out_len.is_null() {
        return SamsungSitStatus::NullPointer;
    }
    let buf = match in_slice(data, len) {
        Ok(b) => b,
        Err(s) => return s,
    };
    match sit::parse_new_broadcast_sms(buf) {
        Ok(page) => {
            if page.len() > crate::MAX_CBS_PAGE {
                return SamsungSitStatus::ArgTooLong;
            }
            core::ptr::copy_nonoverlapping(page.as_ptr(), out, page.len());
            out_len.write(page.len());
            SamsungSitStatus::Ok
        }
        Err(e) => status_from_err(&e),
    }
}

/// Parse a `GET_BROADCAST_SMS_CONFIG` (0x0105) reply into `out`/`out_count`,
/// which must have room for SAMSUNG_SIT_MAX_BROADCAST_RANGES entries.
///
/// A CP that has no config yet is not an error: it comes back as
/// `out_count == 0`.
#[no_mangle]
pub unsafe extern "C" fn samsung_sit_parse_broadcast_sms_config(
    data: *const u8,
    len: usize,
    out: *mut crate::SamsungSitBroadcastRange,
    out_count: *mut usize,
) -> SamsungSitStatus {
    if out.is_null() || out_count.is_null() {
        return SamsungSitStatus::NullPointer;
    }
    let buf = match in_slice(data, len) {
        Ok(b) => b,
        Err(s) => return s,
    };
    match sit::parse_broadcast_sms_config(buf) {
        Ok(ranges) => {
            if ranges.len() > crate::MAX_BROADCAST_RANGES {
                return SamsungSitStatus::ArgTooLong;
            }
            for (i, r) in ranges.iter().enumerate() {
                out.add(i).write((*r).into());
            }
            out_count.write(ranges.len());
            SamsungSitStatus::Ok
        }
        Err(e) => status_from_err(&e),
    }
}

/// Parse a `GET_SMSC_ADDRESS` reply into `out`/`out_len`, which must have room
/// for SAMSUNG_SIT_MAX_SMSC_LEN bytes.
#[no_mangle]
pub unsafe extern "C" fn samsung_sit_parse_smsc_address(
    data: *const u8,
    len: usize,
    out: *mut u8,
    out_len: *mut usize,
) -> SamsungSitStatus {
    if out.is_null() || out_len.is_null() {
        return SamsungSitStatus::NullPointer;
    }
    let buf = match in_slice(data, len) {
        Ok(b) => b,
        Err(s) => return s,
    };
    match sit::parse_smsc_address(buf) {
        Ok(smsc) => {
            core::ptr::copy_nonoverlapping(smsc.as_ptr(), out, smsc.len());
            out_len.write(smsc.len());
            SamsungSitStatus::Ok
        }
        Err(e) => status_from_err(&e),
    }
}

/// Parse a `GET_IMEI` (0x0401) reply into `out`/`out_len`, which must have room
/// for SAMSUNG_SIT_MAX_IMEI_LEN bytes. An unprovisioned IMEI is *not* an error:
/// it comes back as `out_len == 0`.
#[no_mangle]
pub unsafe extern "C" fn samsung_sit_parse_imei(
    data: *const u8,
    len: usize,
    out: *mut u8,
    out_len: *mut usize,
) -> SamsungSitStatus {
    if out.is_null() || out_len.is_null() {
        return SamsungSitStatus::NullPointer;
    }
    let buf = match in_slice(data, len) {
        Ok(b) => b,
        Err(s) => return s,
    };
    match sit::parse_imei(buf) {
        Ok(imei) => {
            let imei = imei.unwrap_or_default();
            core::ptr::copy_nonoverlapping(imei.as_ptr(), out, imei.len());
            out_len.write(imei.len());
            SamsungSitStatus::Ok
        }
        Err(e) => status_from_err(&e),
    }
}

/// Read the CP firmware's software version out of a `GET_IMEISV` (0x0402)
/// reply: the two trailing digits, into `out`/`out_len`, which must have room
/// for SAMSUNG_SIT_SOFTWARE_VERSION_LEN bytes. An unprovisioned CP is *not* an
/// error: it comes back as `out_len == 0`.
#[no_mangle]
pub unsafe extern "C" fn samsung_sit_parse_software_version(
    data: *const u8,
    len: usize,
    out: *mut u8,
    out_len: *mut usize,
) -> SamsungSitStatus {
    if out.is_null() || out_len.is_null() {
        return SamsungSitStatus::NullPointer;
    }
    let buf = match in_slice(data, len) {
        Ok(b) => b,
        Err(s) => return s,
    };
    match sit::parse_software_version(buf) {
        Ok(version) => {
            let version = version.unwrap_or_default();
            core::ptr::copy_nonoverlapping(version.as_ptr(), out, version.len());
            out_len.write(version.len());
            SamsungSitStatus::Ok
        }
        Err(e) => status_from_err(&e),
    }
}

/// Parse the File Control Parameters a `SIM_IO` GET_RESPONSE returned: the
/// file's structure, size and (for a record file) record geometry. `data`/`len`
/// are the response's *payload*, not a SIT frame.
#[no_mangle]
pub unsafe extern "C" fn samsung_sit_parse_file_control_parameters(
    data: *const u8,
    len: usize,
    out: *mut SamsungSitFileControlParameters,
) -> SamsungSitStatus {
    fill(data, len, out, sit::parse_file_control_parameters)
}

/// Parse a `SIM_IO` (0x0208) response. A card refusal is *not* an error here:
/// it comes back as `success == 0` with the card's status word in `sw1`/`sw2`.
#[no_mangle]
pub unsafe extern "C" fn samsung_sit_parse_sim_io(
    data: *const u8,
    len: usize,
    out: *mut SamsungSitSimIoResponse,
) -> SamsungSitStatus {
    fill(data, len, out, sit::parse_sim_io)
}

#[no_mangle]
pub unsafe extern "C" fn samsung_sit_parse_registration(
    data: *const u8,
    len: usize,
    out: *mut SamsungSitRegistration,
) -> SamsungSitStatus {
    fill(data, len, out, sit::parse_registration)
}

/// Parse a `GET_NITZ_TIME` (0x0955) response. A CP with no network time yet is
/// *not* an error: it comes back as `valid == 0` with the rest zeroed.
#[no_mangle]
pub unsafe extern "C" fn samsung_sit_parse_nitz_time(
    data: *const u8,
    len: usize,
    out: *mut SamsungSitNitzTime,
) -> SamsungSitStatus {
    fill(data, len, out, sit::parse_nitz_time)
}

#[no_mangle]
pub unsafe extern "C" fn samsung_sit_parse_operator(
    data: *const u8,
    len: usize,
    out: *mut SamsungSitOperator,
) -> SamsungSitStatus {
    fill(data, len, out, sit::parse_operator)
}

/// Parse a `REGISTRATION_FAILED` (0x074a) indication: which PLMN refused the
/// attach, for which domain, and the 3GPP cause it gave.
#[no_mangle]
pub unsafe extern "C" fn samsung_sit_parse_registration_failed(
    data: *const u8,
    len: usize,
    out: *mut SamsungSitRegistrationFailure,
) -> SamsungSitStatus {
    fill(data, len, out, sit::parse_registration_failed)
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

/// Parse a `GET_CALL_LIST` response into a heap array of [`SamsungSitCall`].
/// Free with `samsung_sit_call_list_free`. An empty list yields a null pointer
/// and a zero count.
#[no_mangle]
pub unsafe extern "C" fn samsung_sit_parse_call_list(
    data: *const u8,
    len: usize,
    out_calls: *mut *mut SamsungSitCall,
    out_count: *mut usize,
) -> SamsungSitStatus {
    if out_calls.is_null() || out_count.is_null() {
        return SamsungSitStatus::NullPointer;
    }
    let buf = match in_slice(data, len) {
        Ok(b) => b,
        Err(s) => return s,
    };
    match sit::parse_call_list(buf) {
        Ok(calls) => {
            let converted: Vec<SamsungSitCall> = calls.into_iter().map(Into::into).collect();
            let n = converted.len();
            if n == 0 {
                out_calls.write(core::ptr::null_mut());
                out_count.write(0);
                return SamsungSitStatus::Ok;
            }
            let ptr = Box::into_raw(converted.into_boxed_slice()).cast::<SamsungSitCall>();
            out_calls.write(ptr);
            out_count.write(n);
            SamsungSitStatus::Ok
        }
        Err(e) => status_from_err(&e),
    }
}

/// Free an array returned by `samsung_sit_parse_call_list`.
#[no_mangle]
pub unsafe extern "C" fn samsung_sit_call_list_free(ptr: *mut SamsungSitCall, count: usize) {
    if ptr.is_null() || count == 0 {
        return;
    }
    drop(Box::from_raw(core::ptr::slice_from_raw_parts_mut(
        ptr, count,
    )));
}

/// Validate a `SET_NETWORK_SELECTION_MANUAL` ack. There is nothing to read out
/// of it -- a refusal is the CP's status, reported as an error here (captured
/// refusals carry 2 `GENERIC_FAILURE` and 7 `CANCELLED`).
#[no_mangle]
pub unsafe extern "C" fn samsung_sit_parse_network_selection_manual_ack(
    data: *const u8,
    len: usize,
) -> SamsungSitStatus {
    let buf = match in_slice(data, len) {
        Ok(b) => b,
        Err(s) => return s,
    };
    match sit::parse_network_selection_manual_ack(buf) {
        Ok(()) => SamsungSitStatus::Ok,
        Err(e) => status_from_err(&e),
    }
}

/// Parse a `NET_SCAN_RESULT` (0x0736) indication into a heap array of
/// `*out_count` networks (`*out_networks`), freed with
/// [`samsung_sit_scanned_network_list_free`]. The CP repeats every network found
/// so far in each batch, so callers should replace rather than accumulate. An
/// empty batch yields a null pointer and a zero count.
#[no_mangle]
pub unsafe extern "C" fn samsung_sit_parse_net_scan_result(
    data: *const u8,
    len: usize,
    out_networks: *mut *mut SamsungSitScannedNetwork,
    out_count: *mut usize,
) -> SamsungSitStatus {
    if out_networks.is_null() || out_count.is_null() {
        return SamsungSitStatus::NullPointer;
    }
    let buf = match in_slice(data, len) {
        Ok(b) => b,
        Err(s) => return s,
    };
    match sit::parse_net_scan_result(buf) {
        Ok(networks) => {
            let converted: Vec<SamsungSitScannedNetwork> =
                networks.into_iter().map(Into::into).collect();
            let n = converted.len();
            if n == 0 {
                out_networks.write(core::ptr::null_mut());
                out_count.write(0);
                return SamsungSitStatus::Ok;
            }
            let ptr =
                Box::into_raw(converted.into_boxed_slice()).cast::<SamsungSitScannedNetwork>();
            out_networks.write(ptr);
            out_count.write(n);
            SamsungSitStatus::Ok
        }
        Err(e) => status_from_err(&e),
    }
}

/// Free an array returned by [`samsung_sit_parse_net_scan_result`].
#[no_mangle]
pub unsafe extern "C" fn samsung_sit_scanned_network_list_free(
    ptr: *mut SamsungSitScannedNetwork,
    count: usize,
) {
    if ptr.is_null() || count == 0 {
        return;
    }
    drop(Box::from_raw(core::ptr::slice_from_raw_parts_mut(
        ptr, count,
    )));
}

/// Parse a `GET_ALLOWED_NETWORK_TYPE_BITMAP` (0x0750) response into the radio
/// generations the CP currently allows.
#[no_mangle]
pub unsafe extern "C" fn samsung_sit_parse_allowed_network_type_bitmap(
    data: *const u8,
    len: usize,
    out: *mut SamsungSitNetworkGenerations,
) -> SamsungSitStatus {
    fill(data, len, out, sit::parse_allowed_network_type_bitmap)
}

/// Parse the NR (type-5) records of a cell-info response into a heap array of
/// `*out_count` cells (`*out_cells`), freed with
/// [`samsung_sit_nr_cell_info_list_free`]. The companion to
/// [`samsung_sit_parse_cell_info_list`]: under EN-DC both views are populated,
/// and an empty NR array means the CP reports no NR cell in reach.
#[no_mangle]
pub unsafe extern "C" fn samsung_sit_parse_nr_cell_info_list(
    data: *const u8,
    len: usize,
    out_cells: *mut *mut SamsungSitCellInfoNr,
    out_count: *mut usize,
) -> SamsungSitStatus {
    if out_cells.is_null() || out_count.is_null() {
        return SamsungSitStatus::NullPointer;
    }
    let buf = match in_slice(data, len) {
        Ok(b) => b,
        Err(s) => return s,
    };
    match sit::parse_cell_info_nr_list(buf) {
        Ok(cells) => {
            let converted: Vec<SamsungSitCellInfoNr> = cells.into_iter().map(Into::into).collect();
            let n = converted.len();
            if n == 0 {
                out_cells.write(core::ptr::null_mut());
                out_count.write(0);
                return SamsungSitStatus::Ok;
            }
            let ptr = Box::into_raw(converted.into_boxed_slice()).cast::<SamsungSitCellInfoNr>();
            out_cells.write(ptr);
            out_count.write(n);
            SamsungSitStatus::Ok
        }
        Err(e) => status_from_err(&e),
    }
}

/// Free an array returned by [`samsung_sit_parse_nr_cell_info_list`].
#[no_mangle]
pub unsafe extern "C" fn samsung_sit_nr_cell_info_list_free(
    ptr: *mut SamsungSitCellInfoNr,
    count: usize,
) {
    if ptr.is_null() || count == 0 {
        return;
    }
    drop(Box::from_raw(core::ptr::slice_from_raw_parts_mut(
        ptr, count,
    )));
}

/// Parse a `GET_FACILITY_LOCK` (0x0209) response into `*out_locked`.
#[no_mangle]
pub unsafe extern "C" fn samsung_sit_parse_facility_lock(
    data: *const u8,
    len: usize,
    out_locked: *mut u8,
) -> SamsungSitStatus {
    if out_locked.is_null() {
        return SamsungSitStatus::NullPointer;
    }
    let buf = match in_slice(data, len) {
        Ok(b) => b,
        Err(s) => return s,
    };
    match sit::parse_facility_lock(buf) {
        Ok(locked) => {
            out_locked.write(u8::from(locked));
            SamsungSitStatus::Ok
        }
        Err(e) => status_from_err(&e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::builders::samsung_sit_build_sim_io;
    use core::mem::MaybeUninit;

    #[test]
    fn registration_reports_vops() {
        use crate::SamsungSitVopsSupport;

        let mut frame = [0u8; 86];
        frame[..8].copy_from_slice(&[1, 0, 1, 7, 86, 0, 2, 0]);
        frame[12] = 5;
        frame[15] = 20;
        for (wire, expected) in [
            (0, SamsungSitVopsSupport::Unsupported),
            (1, SamsungSitVopsSupport::Supported),
            (0xff, SamsungSitVopsSupport::Unknown),
        ] {
            frame[0x2d] = wire;
            let mut result = MaybeUninit::<SamsungSitRegistration>::uninit();
            assert_eq!(unsafe {
                samsung_sit_parse_registration(frame.as_ptr(), frame.len(), result.as_mut_ptr())
            }, SamsungSitStatus::Ok);
            let result = unsafe { result.assume_init() };
            assert_eq!(result.state, 5);
            assert_eq!(result.registered, 1);
            assert_eq!(result.vops_support, expected);
        }
    }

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
    fn build_dial_borrows_c_string() {
        // The only builder taking a C string; check the number lands in the
        // fixed 82-byte slot at frame + 0x0f and that a null arg is rejected.
        let num = core::ffi::CStr::from_bytes_with_nul(b"+15550101\0").unwrap();
        let mut ptr: *mut u8 = core::ptr::null_mut();
        let mut len = 0usize;
        let st =
            unsafe { crate::builders::samsung_sit_build_dial(7, num.as_ptr(), &mut ptr, &mut len) };
        assert_eq!(st, SamsungSitStatus::Ok);
        assert_eq!(len, 104);
        let frame = unsafe { core::slice::from_raw_parts(ptr, len) };
        assert_eq!(&frame[0x0f..0x0f + 9], b"+15550101");
        assert_eq!(frame[0x61], 0x10); // leading '+' -> international TON
        unsafe { crate::samsung_sit_buf_free(ptr, len) };

        let st = unsafe {
            crate::builders::samsung_sit_build_dial(7, core::ptr::null(), &mut ptr, &mut len)
        };
        assert_eq!(st, SamsungSitStatus::NullPointer);
    }

    #[test]
    fn parse_call_list_fills_array() {
        // One MO call, ALERTING, number "0155". Record starts at payload + 4.
        let mut f = [0u8; 12 + 4 + 0x10 + 8];
        let total = f.len() as u8;
        f[..8].copy_from_slice(&[1, 0, 0, 0, total, 0, 1, 0]);
        f[12..16].copy_from_slice(&1u32.to_le_bytes()); // count
        let rec = 16;
        f[rec..rec + 4].copy_from_slice(&3u32.to_le_bytes()); // ALERTING
        f[rec + 4..rec + 8].copy_from_slice(&0u32.to_le_bytes()); // index
        f[rec + 0x0a] = 0; // MO
        f[rec + 0x0e] = 4; // numLen
        f[rec + 0x0f..rec + 0x13].copy_from_slice(b"0155");

        let mut calls: *mut SamsungSitCall = core::ptr::null_mut();
        let mut count = 0usize;
        let st =
            unsafe { samsung_sit_parse_call_list(f.as_ptr(), f.len(), &mut calls, &mut count) };
        assert_eq!(st, SamsungSitStatus::Ok);
        assert_eq!(count, 1);
        let c = unsafe { &*calls };
        assert_eq!(c.state, 3);
        assert_eq!(c.incoming, 0);
        let num = unsafe { core::ffi::CStr::from_ptr(c.number.as_ptr()) };
        assert_eq!(num.to_str().unwrap(), "0155");
        unsafe { samsung_sit_call_list_free(calls, count) };
    }

    #[test]
    fn parse_sim_status_fills_struct() {
        // One application plus the card block: 17 + 63 * 2.
        let mut f = [0u8; 143];
        f[..8].copy_from_slice(&[1, 0, 0, 2, 143, 0, 1, 0]); // 0x0200 response
        f[12..15].copy_from_slice(&[1, 3, 1]); // present, PIN disabled, 1 app
        f[17] = 2; // USIM
        f[18] = 4;
        f[19..23].copy_from_slice(&[0xa0, 0x00, 0x00, 0x00]);
        f[72..80].copy_from_slice(&[3, 1, 3, 10, 3, 10, 0, 5]);
        f[80] = 2; // ATR length
        f[81..83].copy_from_slice(&[0x3b, 0x9e]);
        f[114] = 3; // ICCID length
        f[115..118].copy_from_slice(&[0x98, 0x10, 0xf1]);

        let mut out = MaybeUninit::<SamsungSitSimStatus>::uninit();
        let st = unsafe { samsung_sit_parse_sim_status(f.as_ptr(), f.len(), out.as_mut_ptr()) };
        assert_eq!(st, SamsungSitStatus::Ok);
        let s = unsafe { out.assume_init() };
        assert_eq!(s.present, 1);
        assert_eq!(s.app_count, 1);
        assert_eq!(s.apps[0].aid_len, 4);
        assert_eq!(&s.apps[0].aid[..4], &[0xa0, 0x00, 0x00, 0x00]);
        assert_eq!(s.apps[0].pin1_retries, 3);
        assert_eq!(s.apps[0].puk1_retries, 10);
        assert_eq!(s.atr_len, 2);
        assert_eq!(s.iccid_len, 3);
        assert_eq!(s.eid_len, 0);
    }

    #[test]
    fn sim_io_round_trips_through_the_abi() {
        let path: [u16; 2] = [0x3f00, 0x7fff];
        let mut buf: *mut u8 = core::ptr::null_mut();
        let mut len: usize = 0;
        let st = unsafe {
            samsung_sit_build_sim_io(
                1,
                0xb0,
                0x6f46,
                path.as_ptr(),
                path.len(),
                0,
                0,
                17,
                core::ptr::null(),
                0,
                core::ptr::null(),
                0,
                &mut buf,
                &mut len,
            )
        };
        assert_eq!(st, SamsungSitStatus::Ok);
        assert_eq!(len, 572);
        let frame = unsafe { core::slice::from_raw_parts(buf, len) };
        assert_eq!(&frame[12..16], &[0xb0, 0x02, 0x46, 0x6f]);
        assert_eq!(&frame[16..21], &[0x04, 0x00, 0x3f, 0xff, 0x7f]);
        unsafe { crate::samsung_sit_buf_free(buf, len) };

        // A refusal is reported as success == 0, not as a parse error.
        let mut resp = [0u8; 528];
        resp[..8].copy_from_slice(&[1, 0, 0x08, 0x02, 0x10, 0x02, 1, 0]);
        resp[12..14].copy_from_slice(&[0x6a, 0x82]);
        let mut out = MaybeUninit::<SamsungSitSimIoResponse>::uninit();
        let st = unsafe { samsung_sit_parse_sim_io(resp.as_ptr(), resp.len(), out.as_mut_ptr()) };
        assert_eq!(st, SamsungSitStatus::Ok);
        let r = unsafe { out.assume_init() };
        assert_eq!(r.success, 0);
        assert_eq!(r.sw1, 0x6a);
        assert_eq!(r.data_len, 0);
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
    fn nitz_time_reports_absence_as_valid_zero() {
        // 2026-07-30 16:55:50 UTC, +02:00 with 1 h DST, 91171 ms old, on the
        // 001/01 test network.
        let mut f = [0u8; 37];
        f[..8].copy_from_slice(&[1, 0, 0x55, 0x09, 37, 0, 1, 0]);
        f[12] = 1;
        f[13..22].copy_from_slice(&[26, 7, 30, 16, 55, 50, 8, 1, 4]);
        f[22] = 1;
        f[23..29].copy_from_slice(b"00101#");
        f[29..37].copy_from_slice(&91_171u64.to_le_bytes());

        let mut out = MaybeUninit::<SamsungSitNitzTime>::uninit();
        let st = unsafe { samsung_sit_parse_nitz_time(f.as_ptr(), f.len(), out.as_mut_ptr()) };
        assert_eq!(st, SamsungSitStatus::Ok);
        let t = unsafe { out.assume_init() };
        assert_eq!(t.valid, 1);
        assert_eq!((t.year, t.month, t.day), (2026, 7, 30));
        assert_eq!(t.timezone_quarter_hours, 8);
        assert_eq!(t.age_ms, 91_171);
        let plmn = unsafe { core::ffi::CStr::from_ptr(t.plmn.as_ptr()) };
        assert_eq!(plmn.to_str().unwrap(), "00101");

        // A CP with no NITZ answers with a zeroed payload: Ok, valid == 0.
        let mut empty = [0u8; 37];
        empty[..8].copy_from_slice(&[1, 0, 0x55, 0x09, 37, 0, 1, 0]);
        let mut none = MaybeUninit::<SamsungSitNitzTime>::uninit();
        let st =
            unsafe { samsung_sit_parse_nitz_time(empty.as_ptr(), empty.len(), none.as_mut_ptr()) };
        assert_eq!(st, SamsungSitStatus::Ok);
        assert_eq!(unsafe { none.assume_init() }.valid, 0);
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
