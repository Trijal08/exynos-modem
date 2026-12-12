//! `#[repr(C)]` structs the C ABI exposes -- one per parsed message -- plus the
//! conversions from [`samsung_sit`]'s idiomatic Rust types. `build.rs` generates
//! `include/samsung_sit_ffi.h` from these with cbindgen.

use core::ffi::c_char;

use samsung_sit::{
    BroadcastRange,
    Call, CarrierSimInfo, CellInfoLte, CellInfoNr, DataCall, EfStructure, FileControlParameters,
    BaseBandVersion, IpPair, NetworkGenerations, NetworkSelectionMode, NitzTime, Operator,
    RadioState,
    Registration, RegistrationFailure,
    ManualBandMode,
    ScannedNetwork, Signal, SimIoResponse, SimSlotStatus, SimStatus, SmsDeliver, StructVersions,
};

use crate::{
    SamsungSitNetworkSelectionMode, SamsungSitRadioState, SamsungSitVopsSupport, MAX_APPS, MAX_PORTS,
    MAX_BANDS, MAX_BAND_PAYLOAD, MAX_SIM_IO_DATA, MAX_SLOTS, MAX_SMS_PDU, MAX_VERSION_FIELD,
};

/// Copy `s` into a fixed NUL-terminated C buffer, truncating to fit.
pub(crate) fn copy_cstr(dst: &mut [c_char], s: &str) {
    dst.fill(0);
    let bytes = s.as_bytes();
    let n = bytes.len().min(dst.len() - 1);
    for (d, &b) in dst.iter_mut().zip(&bytes[..n]) {
        *d = b as c_char;
    }
}

/// The CP's version block. Every field is a NUL-terminated string, empty when
/// the CP does not report it.
#[repr(C)]
pub struct SamsungSitBaseBandVersion {
    pub sw_ver: [c_char; MAX_VERSION_FIELD],
    pub hw_ver: [c_char; MAX_VERSION_FIELD],
    pub rf_cal_date: [c_char; MAX_VERSION_FIELD],
    pub prod_code: [c_char; MAX_VERSION_FIELD],
    pub model_id: [c_char; MAX_VERSION_FIELD],
    pub cp_chipset: [c_char; MAX_VERSION_FIELD],
}

impl From<BaseBandVersion> for SamsungSitBaseBandVersion {
    fn from(v: BaseBandVersion) -> Self {
        let mut out = Self {
            sw_ver: [0; MAX_VERSION_FIELD],
            hw_ver: [0; MAX_VERSION_FIELD],
            rf_cal_date: [0; MAX_VERSION_FIELD],
            prod_code: [0; MAX_VERSION_FIELD],
            model_id: [0; MAX_VERSION_FIELD],
            cp_chipset: [0; MAX_VERSION_FIELD],
        };
        for (dst, src) in [
            (&mut out.sw_ver, v.sw_ver),
            (&mut out.hw_ver, v.hw_ver),
            (&mut out.rf_cal_date, v.rf_cal_date),
            (&mut out.prod_code, v.prod_code),
            (&mut out.model_id, v.model_id),
            (&mut out.cp_chipset, v.cp_chipset),
        ] {
            copy_cstr(dst, src.as_deref().unwrap_or(""));
        }
        out
    }
}

/// The struct versions the CP announced in its `SET_DEVICE_INFO` reply, with
/// the codec's verdict on each. A version of 0 means the CP did not name that
/// layout, which is not an error and counts as supported: a layout it stays
/// quiet about is one it has made no claim about.
#[repr(C)]
pub struct SamsungSitStructVersions {
    pub cell_info: u8,
    pub cell_identity: u8,
    pub signal_strength: u8,
    /// Zero when this codec has no parser for the announced version.
    pub cell_info_supported: u8,
    pub cell_identity_supported: u8,
    pub signal_strength_supported: u8,
}

impl From<StructVersions> for SamsungSitStructVersions {
    fn from(v: StructVersions) -> Self {
        Self {
            cell_info: v.cell_info.unwrap_or(0),
            cell_identity: v.cell_identity.unwrap_or(0),
            signal_strength: v.signal_strength.unwrap_or(0),
            cell_info_supported: v.cell_info_supported() as u8,
            cell_identity_supported: v.cell_identity_supported() as u8,
            signal_strength_supported: v.signal_strength_supported() as u8,
        }
    }
}

/// Per-RAT band lists from `GET_MANUAL_BAND_MODE`, plus the request payload the
/// setters need. Band numbers are 3GPP, not the codec's bit positions.
///
/// `payload` is the response's own 87 bytes, kept so a caller can hand it back
/// to `samsung_sit_band_payload_*` -- the request is built *from* a read, since
/// the supported block is the CP's report of the part and not ours to invent.
#[repr(C)]
pub struct SamsungSitManualBandMode {
    pub manual_mode: u8,
    pub supported_lte_len: u8,
    pub supported_lte: [u16; MAX_BANDS],
    pub supported_wcdma_len: u8,
    pub supported_wcdma: [u16; MAX_BANDS],
    pub current_lte_len: u8,
    pub current_lte: [u16; MAX_BANDS],
    pub current_wcdma_len: u8,
    pub current_wcdma: [u16; MAX_BANDS],
    pub payload: [u8; MAX_BAND_PAYLOAD],
    pub payload_len: usize,
}

fn copy_bands(dst: &mut [u16; MAX_BANDS], src: &[u16]) -> u8 {
    let n = src.len().min(MAX_BANDS);
    dst[..n].copy_from_slice(&src[..n]);
    n as u8
}

impl From<ManualBandMode> for SamsungSitManualBandMode {
    fn from(m: ManualBandMode) -> Self {
        let mut o: Self = unsafe { core::mem::zeroed() };
        o.manual_mode = m.manual_mode as u8;
        o.supported_lte_len = copy_bands(&mut o.supported_lte, &m.supported.lte);
        o.supported_wcdma_len = copy_bands(&mut o.supported_wcdma, &m.supported.wcdma);
        let cur = m.current();
        o.current_lte_len = copy_bands(&mut o.current_lte, &cur.lte);
        o.current_wcdma_len = copy_bands(&mut o.current_wcdma, &cur.wcdma);
        let n = m.payload.len().min(MAX_BAND_PAYLOAD);
        o.payload[..n].copy_from_slice(&m.payload[..n]);
        o.payload_len = n;
        o
    }
}

impl From<NetworkSelectionMode> for SamsungSitNetworkSelectionMode {
    fn from(m: NetworkSelectionMode) -> Self {
        match m {
            NetworkSelectionMode::Automatic => Self::Automatic,
            NetworkSelectionMode::Manual => Self::Manual,
        }
    }
}

impl From<RadioState> for SamsungSitRadioState {
    fn from(r: RadioState) -> Self {
        match r {
            RadioState::Unknown => Self::Unknown,
            RadioState::Off => Self::Off,
            RadioState::On => Self::On,
        }
    }
}

#[repr(C)]
pub struct SamsungSitSimApp {
    pub app_type: u8,
    pub aid_len: u8,
    pub aid: [u8; 16],
    pub pin1_state: u8,
    pub pin2_state: u8,
    pub pin1_retries: u8,
    pub puk1_retries: u8,
    pub pin2_retries: u8,
    pub puk2_retries: u8,
    pub app_state: u8,
}

/// The card, its applications and its identifiers. `atr`/`iccid`/`eid` are
/// length-prefixed fixed slots; ICCID and EID are BCD with swapped nibbles.
#[repr(C)]
pub struct SamsungSitSimStatus {
    pub card_state: u8,
    pub universal_pin_state: u8,
    pub present: u8,
    /// Applications the card reports, capped at [`MAX_APPS`].
    pub app_count: u8,
    pub apps: [SamsungSitSimApp; MAX_APPS],
    pub atr_len: u8,
    pub atr: [u8; 33],
    pub iccid_len: u8,
    pub iccid: [u8; 10],
    pub eid_len: u8,
    pub eid: [u8; 16],
}

/// Copy a length-prefixed byte field into its fixed C slot.
fn copy_bytes(dst: &mut [u8], out_len: &mut u8, src: &[u8]) {
    dst.fill(0);
    let n = src.len().min(dst.len());
    dst[..n].copy_from_slice(&src[..n]);
    *out_len = n as u8;
}

impl From<SimStatus> for SamsungSitSimStatus {
    fn from(s: SimStatus) -> Self {
        let mut o: Self = unsafe { core::mem::zeroed() };
        o.card_state = s.card_state;
        o.universal_pin_state = s.universal_pin_state;
        o.present = s.present as u8;
        o.app_count = s.apps.len().min(MAX_APPS) as u8;
        for (out, app) in o.apps.iter_mut().zip(s.apps) {
            out.app_type = app.app_type;
            copy_bytes(&mut out.aid, &mut out.aid_len, &app.aid);
            out.pin1_state = app.pin1_state;
            out.pin2_state = app.pin2_state;
            out.pin1_retries = app.pin1_retries;
            out.puk1_retries = app.puk1_retries;
            out.pin2_retries = app.pin2_retries;
            out.puk2_retries = app.puk2_retries;
            out.app_state = app.app_state;
        }
        copy_bytes(&mut o.atr, &mut o.atr_len, &s.atr);
        copy_bytes(&mut o.iccid, &mut o.iccid_len, &s.iccid);
        copy_bytes(&mut o.eid, &mut o.eid_len, &s.eid);
        o
    }
}

/// How an elementary file is organised, from a `GET_RESPONSE`.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SamsungSitEfStructure {
    Transparent = 0,
    LinearFixed = 1,
    Cyclic = 2,
}

/// What a `GET_RESPONSE` says about a file. `record_len`/`record_count` are
/// zero for a transparent file; `has_file_id` says whether the card named it.
#[repr(C)]
pub struct SamsungSitFileControlParameters {
    pub structure: SamsungSitEfStructure,
    pub has_file_id: u8,
    pub file_id: u16,
    pub size: u16,
    pub record_len: u8,
    pub record_count: u8,
}

impl From<FileControlParameters> for SamsungSitFileControlParameters {
    fn from(p: FileControlParameters) -> Self {
        Self {
            structure: match p.structure {
                EfStructure::Transparent => SamsungSitEfStructure::Transparent,
                EfStructure::LinearFixed => SamsungSitEfStructure::LinearFixed,
                EfStructure::Cyclic => SamsungSitEfStructure::Cyclic,
            },
            has_file_id: p.file_id.is_some() as u8,
            file_id: p.file_id.unwrap_or(0),
            size: p.size,
            record_len: p.record_len,
            record_count: p.record_count,
        }
    }
}

/// One inclusive range of cell broadcast message identifiers, and whether the
/// CP should accept it. 4352-4356 are ETWS, 4370 onwards CMAS.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SamsungSitBroadcastRange {
    pub from_service_id: u16,
    pub to_service_id: u16,
    pub from_code_scheme: u8,
    pub to_code_scheme: u8,
    /// Non-zero to accept this range.
    pub selected: u8,
}

impl From<BroadcastRange> for SamsungSitBroadcastRange {
    fn from(r: BroadcastRange) -> Self {
        Self {
            from_service_id: r.from_service_id,
            to_service_id: r.to_service_id,
            from_code_scheme: r.from_code_scheme,
            to_code_scheme: r.to_code_scheme,
            selected: r.selected as u8,
        }
    }
}

impl From<SamsungSitBroadcastRange> for BroadcastRange {
    fn from(r: SamsungSitBroadcastRange) -> Self {
        Self {
            from_service_id: r.from_service_id,
            to_service_id: r.to_service_id,
            from_code_scheme: r.from_code_scheme,
            to_code_scheme: r.to_code_scheme,
            selected: r.selected != 0,
        }
    }
}

/// A delivered SMS: the TPDU as it arrived, plus which transport carried it.
#[repr(C)]
pub struct SamsungSitSmsDeliver {
    pub format: u8,
    /// Non-zero when it came over IMS, which selects the ack to answer with.
    pub over_ims: u8,
    /// Non-zero when this is a delivery report rather than a message.
    pub status_report: u8,
    pub pdu_len: u16,
    pub pdu: [u8; MAX_SMS_PDU],
}

impl From<SmsDeliver> for SamsungSitSmsDeliver {
    fn from(d: SmsDeliver) -> Self {
        let mut o: Self = unsafe { core::mem::zeroed() };
        o.format = d.format;
        o.over_ims = d.over_ims as u8;
        o.status_report = d.status_report as u8;
        let n = d.pdu.len().min(MAX_SMS_PDU);
        o.pdu[..n].copy_from_slice(&d.pdu[..n]);
        o.pdu_len = n as u16;
        o
    }
}

/// A `SIM_IO` reply: the card's status word and the bytes it returned.
#[repr(C)]
pub struct SamsungSitSimIoResponse {
    pub sw1: u8,
    pub sw2: u8,
    /// Non-zero when the status word says the card handled the command.
    pub success: u8,
    pub data_len: u16,
    pub data: [u8; MAX_SIM_IO_DATA],
}

impl From<SimIoResponse> for SamsungSitSimIoResponse {
    fn from(r: SimIoResponse) -> Self {
        let mut o: Self = unsafe { core::mem::zeroed() };
        o.sw1 = r.sw1;
        o.sw2 = r.sw2;
        o.success = r.is_success() as u8;
        let n = r.data.len().min(MAX_SIM_IO_DATA);
        o.data[..n].copy_from_slice(&r.data[..n]);
        o.data_len = n as u16;
        o
    }
}

#[repr(C)]
pub struct SamsungSitRegistration {
    pub state: u8,
    pub radio_technology: u8,
    pub registered: u8,
    pub vops_support: SamsungSitVopsSupport,
}

impl From<Registration> for SamsungSitRegistration {
    fn from(r: Registration) -> Self {
        Self {
            state: r.state,
            radio_technology: r.radio_technology,
            registered: r.registered as u8,
            vops_support: r.vops_supported.into(),
        }
    }
}

/// The last NITZ the CP received. The timestamp is UTC and `age_ms` says how
/// long ago it arrived, so the network's current time is the two added
/// together; `timezone_quarter_hours` is the network's offset from UTC.
#[repr(C)]
pub struct SamsungSitNitzTime {
    /// Zero when the CP holds no network time yet -- every other field then
    /// reads zero as well. Not an error: an unattached CP simply has nothing to
    /// report.
    pub valid: u8,
    pub year: u16,
    /// 1-12.
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
    pub timezone_quarter_hours: i8,
    pub daylight_saving_hours: u8,
    /// ISO day of week: 1 = Monday.
    pub day_of_week: u8,
    pub plmn: [c_char; 7],
    pub age_ms: u64,
}

impl From<Option<NitzTime>> for SamsungSitNitzTime {
    fn from(time: Option<NitzTime>) -> Self {
        let mut o: Self = unsafe { core::mem::zeroed() };
        let Some(t) = time else {
            return o;
        };
        o.valid = 1;
        o.year = t.year;
        o.month = t.month;
        o.day = t.day;
        o.hour = t.hour;
        o.minute = t.minute;
        o.second = t.second;
        o.timezone_quarter_hours = t.timezone_quarter_hours;
        o.daylight_saving_hours = t.daylight_saving_hours;
        o.day_of_week = t.day_of_week;
        copy_cstr(&mut o.plmn, &t.plmn);
        o.age_ms = t.age_ms;
        o
    }
}

#[repr(C)]
pub struct SamsungSitOperator {
    pub plmn: [c_char; 7],
    pub operator_short: [c_char; 33],
    pub operator_long: [c_char; 65],
}

/// A network's refusal of an attach, from `REGISTRATION_FAILED` (0x074a).
/// `cause` and `additional_cause` use `SAMSUNG_SIT_CAUSE_NONE` when the CP
/// reports none.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SamsungSitRegistrationFailure {
    pub plmn: [c_char; 7],
    pub circuit_switched: u8,
    pub packet_switched: u8,
    pub cause: u16,
    pub additional_cause: u16,
    /// The network is asking for a fresh attach rather than refusing outright.
    pub retryable: u8,
}

/// Stands in for an absent cause; no 3GPP cause uses it, and it keeps the
/// "absent" case out of the valid 0..=255 range.
pub const SAMSUNG_SIT_CAUSE_NONE: u16 = 0xffff;

impl From<RegistrationFailure> for SamsungSitRegistrationFailure {
    fn from(f: RegistrationFailure) -> Self {
        let mut o: Self = unsafe { core::mem::zeroed() };
        copy_cstr(&mut o.plmn, &f.plmn);
        o.circuit_switched = f.circuit_switched as u8;
        o.packet_switched = f.packet_switched as u8;
        o.cause = f.cause.map_or(SAMSUNG_SIT_CAUSE_NONE, u16::from);
        o.additional_cause = f.additional_cause.map_or(SAMSUNG_SIT_CAUSE_NONE, u16::from);
        o.retryable = f.is_retryable() as u8;
        o
    }
}

impl From<Operator> for SamsungSitOperator {
    fn from(op: Operator) -> Self {
        let mut o: Self = unsafe { core::mem::zeroed() };
        copy_cstr(&mut o.plmn, &op.plmn);
        copy_cstr(&mut o.operator_short, &op.short_name);
        copy_cstr(&mut o.operator_long, &op.long_name);
        o
    }
}

#[repr(C)]
pub struct SamsungSitSignal {
    pub version: u8,
    pub rat_mask: u16,

    pub has_gsm: u8,
    pub gsm_signal_strength: i32,
    pub gsm_bit_error_rate: i32,
    pub gsm_timing_advance: i32,

    pub has_wcdma: u8,
    pub wcdma_signal_strength: i32,
    pub wcdma_bit_error_rate: i32,
    pub wcdma_rscp: i32,
    pub wcdma_ecno: i32,

    pub has_lte: u8,
    pub lte_signal_strength: i32,
    pub lte_rsrp: i32,
    pub lte_rsrq: i32,
    pub lte_rssnr: i32,
    pub lte_cqi_table_index: i32,
    pub lte_cqi: i32,
    pub lte_timing_advance: i32,

    pub has_nr5g: u8,
    pub nr5g_ss_rsrp: i32,
    pub nr5g_ss_rsrq: i32,
    pub nr5g_ss_sinr: i32,
    pub nr5g_csi_rsrp: i32,
    pub nr5g_csi_rsrq: i32,
    pub nr5g_csi_sinr: i32,
    pub nr5g_timing_advance: i32,
}

impl From<Signal> for SamsungSitSignal {
    fn from(s: Signal) -> Self {
        let mut o: Self = unsafe { core::mem::zeroed() };
        o.version = s.version;
        o.rat_mask = s.rat_mask;
        // The optional metrics carry the RIL "unavailable" sentinel (INT32_MAX)
        // unless the layout actually supplies them.
        o.gsm_timing_advance = i32::MAX;
        o.lte_cqi_table_index = i32::MAX;
        o.nr5g_timing_advance = i32::MAX;
        if let Some(g) = s.gsm {
            o.has_gsm = 1;
            o.gsm_signal_strength = g.signal_strength;
            o.gsm_bit_error_rate = g.bit_error_rate;
            if let Some(ta) = g.timing_advance {
                o.gsm_timing_advance = ta;
            }
        }
        if let Some(w) = s.wcdma {
            o.has_wcdma = 1;
            o.wcdma_signal_strength = w.signal_strength;
            o.wcdma_bit_error_rate = w.bit_error_rate;
            o.wcdma_rscp = w.rscp;
            o.wcdma_ecno = w.ecno;
        }
        if let Some(l) = s.lte {
            o.has_lte = 1;
            o.lte_signal_strength = l.signal_strength;
            o.lte_rsrp = l.rsrp;
            o.lte_rsrq = l.rsrq;
            o.lte_rssnr = l.rssnr;
            if let Some(cqi) = l.cqi_table_index {
                o.lte_cqi_table_index = cqi;
            }
            o.lte_cqi = l.cqi;
            o.lte_timing_advance = l.timing_advance;
        }
        if let Some(n) = s.nr5g {
            o.has_nr5g = 1;
            o.nr5g_ss_rsrp = n.ss_rsrp;
            o.nr5g_ss_rsrq = n.ss_rsrq;
            o.nr5g_ss_sinr = n.ss_sinr;
            o.nr5g_csi_rsrp = n.csi_rsrp;
            o.nr5g_csi_rsrq = n.csi_rsrq;
            o.nr5g_csi_sinr = n.csi_sinr;
            if let Some(ta) = n.timing_advance {
                o.nr5g_timing_advance = ta;
            }
        }
        o
    }
}

#[repr(C)]
pub struct SamsungSitCellInfoLte {
    pub registered: u8,
    pub connection_status: u8,
    pub operator_id: [c_char; 7],
    pub ci: u32,
    pub physical_ci: u32,
    pub tac: u32,
    pub earfcn: u32,
    pub bandwidth: u32,
    pub rsrp: i32,
    pub rsrq: i32,
    pub rssnr: i32,
    pub timing_advance: i32,
}

impl From<CellInfoLte> for SamsungSitCellInfoLte {
    fn from(c: CellInfoLte) -> Self {
        let mut o: Self = unsafe { core::mem::zeroed() };
        o.registered = c.registered as u8;
        o.connection_status = c.connection_status;
        copy_cstr(&mut o.operator_id, &c.operator_id);
        o.ci = c.ci;
        o.physical_ci = c.physical_ci;
        o.tac = c.tac;
        o.earfcn = c.earfcn;
        o.bandwidth = c.bandwidth;
        o.rsrp = c.rsrp;
        o.rsrq = c.rsrq;
        o.rssnr = c.rssnr;
        o.timing_advance = c.timing_advance;
        o
    }
}

/// An address slot carrying either or both families (binary octets). The caller
/// formats these into whatever string form it needs.
#[repr(C)]
pub struct SamsungSitIpPair {
    pub has_v4: u8,
    pub v4: [u8; 4],
    pub has_v6: u8,
    pub v6: [u8; 16],
}

impl From<IpPair> for SamsungSitIpPair {
    fn from(p: IpPair) -> Self {
        let mut o: Self = unsafe { core::mem::zeroed() };
        if let Some(a) = p.v4 {
            o.has_v4 = 1;
            o.v4 = a.octets();
        }
        if let Some(a) = p.v6 {
            o.has_v6 = 1;
            o.v6 = a.octets();
        }
        o
    }
}

/// The wire has three P-CSCF slots per family, so a C caller never needs more.
pub const SAMSUNG_SIT_PCSCF_MAX: usize = 3;

#[repr(C)]
pub struct SamsungSitDataCall {
    pub cause: u16,
    pub cid: u8,
    pub active: u8,
    pub address: SamsungSitIpPair,
    pub dns: [SamsungSitIpPair; 2],
    pub pcscf_v4_count: u8,
    pub pcscf_v4: [[u8; 4]; SAMSUNG_SIT_PCSCF_MAX],
    pub pcscf_v6_count: u8,
    pub pcscf_v6: [[u8; 16]; SAMSUNG_SIT_PCSCF_MAX],
    pub mtu: u32,
}

impl From<DataCall> for SamsungSitDataCall {
    fn from(d: DataCall) -> Self {
        let DataCall {
            cause,
            cid,
            active,
            address,
            dns,
            pcscf,
            mtu,
        } = d;
        let [dns0, dns1] = dns;
        let mut o = Self {
            cause,
            cid,
            active: active as u8,
            address: address.into(),
            dns: [dns0.into(), dns1.into()],
            pcscf_v4_count: 0,
            pcscf_v4: [[0u8; 4]; SAMSUNG_SIT_PCSCF_MAX],
            pcscf_v6_count: 0,
            pcscf_v6: [[0u8; 16]; SAMSUNG_SIT_PCSCF_MAX],
            mtu,
        };
        for (slot, addr) in o.pcscf_v4.iter_mut().zip(&pcscf.v4) {
            *slot = addr.octets();
            o.pcscf_v4_count += 1;
        }
        for (slot, addr) in o.pcscf_v6.iter_mut().zip(&pcscf.v6) {
            *slot = addr.octets();
            o.pcscf_v6_count += 1;
        }
        o
    }
}

#[repr(C)]
pub struct SamsungSitCarrierSimInfo {
    pub iccid: [c_char; 21],
    pub imsi: [c_char; 16],
}

impl From<CarrierSimInfo> for SamsungSitCarrierSimInfo {
    fn from(c: CarrierSimInfo) -> Self {
        let mut o: Self = unsafe { core::mem::zeroed() };
        copy_cstr(&mut o.iccid, &c.iccid);
        copy_cstr(&mut o.imsi, &c.imsi);
        o
    }
}

#[repr(C)]
pub struct SamsungSitSimPort {
    pub iccid_len: u8,
    pub iccid: [u8; 10],
    pub logical_slot_id: u8,
    pub state: u8,
}

#[repr(C)]
pub struct SamsungSitSimSlot {
    pub card_state: u8,
    pub atr_len: u8,
    pub atr: [u8; 33],
    pub eid_len: u8,
    pub eid: [u8; 16],
    pub port_count: u8,
    pub ports: [SamsungSitSimPort; MAX_PORTS],
}

#[repr(C)]
pub struct SamsungSitSimSlotStatus {
    pub legacy: u8,
    pub slot_count: u8,
    pub slots: [SamsungSitSimSlot; MAX_SLOTS],
}

impl From<SimSlotStatus> for SamsungSitSimSlotStatus {
    fn from(s: SimSlotStatus) -> Self {
        let mut o: Self = unsafe { core::mem::zeroed() };
        o.legacy = s.legacy as u8;
        o.slot_count = s.slots.len().min(MAX_SLOTS) as u8;
        for (slot_out, slot) in o.slots.iter_mut().zip(s.slots) {
            slot_out.card_state = slot.card_state;
            let n = slot.atr.len().min(slot_out.atr.len());
            slot_out.atr_len = n as u8;
            slot_out.atr[..n].copy_from_slice(&slot.atr[..n]);
            let n = slot.eid.len().min(slot_out.eid.len());
            slot_out.eid_len = n as u8;
            slot_out.eid[..n].copy_from_slice(&slot.eid[..n]);
            slot_out.port_count = slot.ports.len().min(MAX_PORTS) as u8;
            for (port_out, port) in slot_out.ports.iter_mut().zip(slot.ports) {
                let n = port.iccid.len().min(port_out.iccid.len());
                port_out.iccid_len = n as u8;
                port_out.iccid[..n].copy_from_slice(&port.iccid[..n]);
                port_out.logical_slot_id = port.logical_slot_id;
                port_out.state = port.state;
            }
        }
        o
    }
}

/// Input mapping entry for `samsung_sit_build_set_logical_slot_mapping`.
#[repr(C)]
pub struct SamsungSitLogicalSlotMapping {
    pub physical_slot_id: u8,
    pub port_id: u8,
}

/// Credentials for an APN, for the three requests that name one.
///
/// Pass NULL wherever this is accepted to send none, which is the ordinary
/// case. `user` and `password` may each be NULL independently and are treated
/// as empty. `auth_type` is the CP's own numbering -- 0 none, 1 PAP, 2 CHAP,
/// 3 either -- and anything outside that range is rejected rather than
/// silently clamped, so a caller passing Android's "unknown" (-1) hears about
/// it instead of quietly authenticating with nothing.
#[repr(C)]
pub struct SamsungSitApnAuth {
    pub auth_type: u8,
    pub user: *const core::ffi::c_char,
    pub password: *const core::ffi::c_char,
}

/// One entry of a `GET_CALL_LIST` response.
///
/// `state` is the raw `RIL_CallState` rather than a shim-local enum: the wire
/// values are the stock RIL ones (0 ACTIVE, 1 HOLDING, 2 DIALING, 3 ALERTING,
/// 4 INCOMING, 5 WAITING) and map straight onto `MMCallState`, so re-encoding
/// them here would only add a lossy hop for codes we do not model.
#[repr(C)]
pub struct SamsungSitCall {
    pub state: u32,
    pub index: u32,
    /// 1 for a mobile-terminated (incoming) call, 0 for mobile-originated.
    pub incoming: u8,
    /// NUL-terminated; the DIAL field caps the number at 82 digits.
    pub number: [c_char; 84],
}

impl From<Call> for SamsungSitCall {
    fn from(c: Call) -> Self {
        let mut o: Self = unsafe { core::mem::zeroed() };
        o.state = c.state.to_wire();
        o.index = c.index;
        o.incoming = u8::from(c.incoming);
        copy_cstr(&mut o.number, &c.number);
        o
    }
}

#[repr(C)]
pub struct SamsungSitScannedNetwork {
    /// NUL-terminated PLMN digits (MCC+MNC).
    pub plmn: [c_char; 7],
    /// 1 on the PLMN the CP is currently registered on.
    pub serving: u8,
    /// Raw scan RAT id; 2 is LTE (`SAMSUNG_SIT_SCAN_RAT_LTE`).
    pub rat: u8,
}

impl From<ScannedNetwork> for SamsungSitScannedNetwork {
    fn from(n: ScannedNetwork) -> Self {
        let mut o: Self = unsafe { core::mem::zeroed() };
        copy_cstr(&mut o.plmn, &n.plmn);
        o.serving = u8::from(n.serving);
        o.rat = n.rat;
        o
    }
}

/// Radio generations the CP may use. Each field is a C boolean (0 or 1).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SamsungSitNetworkGenerations {
    pub gsm: u8,
    pub umts: u8,
    pub lte: u8,
    pub nr: u8,
}

impl From<NetworkGenerations> for SamsungSitNetworkGenerations {
    fn from(g: NetworkGenerations) -> Self {
        Self {
            gsm: u8::from(g.gsm),
            umts: u8::from(g.umts),
            lte: u8::from(g.lte),
            nr: u8::from(g.nr),
        }
    }
}

impl From<SamsungSitNetworkGenerations> for NetworkGenerations {
    fn from(g: SamsungSitNetworkGenerations) -> Self {
        Self {
            gsm: g.gsm != 0,
            umts: g.umts != 0,
            lte: g.lte != 0,
            nr: g.nr != 0,
        }
    }
}

/// One NR cell record. Under EN-DC these arrive alongside the LTE records, so an
/// empty array means the CP is not reporting any NR cell in reach.
#[repr(C)]
pub struct SamsungSitCellInfoNr {
    pub registered: u8,
    pub connection_status: u8,
    pub operator_id: [c_char; 7],
    /// NR Cell Identity, 36-bit.
    pub nci: u64,
    pub physical_ci: u32,
    pub tac: u32,
    pub nrarfcn: u32,
    pub ss_rsrp: i32,
    pub ss_rsrq: i32,
    pub ss_sinr: i32,
    pub csi_rsrp: i32,
    pub csi_rsrq: i32,
    pub csi_sinr: i32,
}

impl From<CellInfoNr> for SamsungSitCellInfoNr {
    fn from(c: CellInfoNr) -> Self {
        let mut o: Self = unsafe { core::mem::zeroed() };
        o.registered = u8::from(c.registered);
        o.connection_status = c.connection_status;
        copy_cstr(&mut o.operator_id, &c.operator_id);
        o.nci = c.nci;
        o.physical_ci = c.physical_ci;
        o.tac = c.tac;
        o.nrarfcn = c.nrarfcn;
        o.ss_rsrp = c.ss_rsrp;
        o.ss_rsrq = c.ss_rsrq;
        o.ss_sinr = c.ss_sinr;
        o.csi_rsrp = c.csi_rsrp;
        o.csi_rsrq = c.csi_rsrq;
        o.csi_sinr = c.csi_sinr;
        o
    }
}
