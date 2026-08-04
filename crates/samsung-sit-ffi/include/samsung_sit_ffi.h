/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 The exynos-modem authors */

/*
 * C ABI for the samsung-sit codec (Rust). GENERATED from the #[repr(C)] types
 * in ../src/ by build.rs (cbindgen) -- do not edit by hand. GLib-free: builders
 * return a heap byte buffer via out-params, parsers fill a caller-provided
 * struct, errors are a status code plus samsung_sit_last_error_message(). A
 * GLib-based caller re-wraps these into its own GByteArray/GError types behind a
 * thin C adapter.
 *
 * Contract for every function:
 *   - out-pointers must be non-null (else SAMSUNG_SIT_STATUS_NULL_POINTER);
 *   - on any non-OK return, out-params are left untouched;
 *   - byte buffers from samsung_sit_build_* are freed with samsung_sit_buf_free;
 *   - the cell-info array is freed with samsung_sit_cell_info_list_free.
 */

#ifndef SAMSUNG_SIT_FFI_H
#define SAMSUNG_SIT_FFI_H

#include <stddef.h>
#include <stdint.h>

/*
 SIM-slot table dimensions, surfaced to C for the fixed-size arrays in
 [`SamsungSitSimSlotStatus`]. Defined here (not imported) so the generated
 header carries their `#define`s; the asserts keep them locked to the codec.
 */
#define SAMSUNG_SIT_MAX_SIM_SLOTS 4

#define SAMSUNG_SIT_MAX_SIM_PORTS 4

/*
 Applications a [`SamsungSitSimStatus`] carries. RIL's own cap; the captured
 cards report two (a USIM and a PKCS-15 application).
 */
#define SAMSUNG_SIT_MAX_SIM_APPS 8

/*
 Buffer a caller must provide to `samsung_sit_parse_smsc_address`.
 */
#define SAMSUNG_SIT_MAX_SMSC_LEN 12

/*
 Size of each string field in a [`SamsungSitBaseBandVersion`], the longest
 the 0x0901 block carries plus a NUL.
 */
#define SAMSUNG_SIT_MAX_VERSION_FIELD 33

/*
 Selector asking 0x0901 for every field; the only one downstream sends.
 */
#define SAMSUNG_SIT_VERSION_ALL_FIELDS 255

/*
 Size of each string field in `samsung_sit_build_device_info`, NUL included.
 */
#define SAMSUNG_SIT_MAX_DEVICE_INFO_FIELD 32

/*
 Buffer a caller must provide to `samsung_sit_parse_imei`.
 */
#define SAMSUNG_SIT_MAX_IMEI_LEN 15

/*
 Band-list slots in a [`SamsungSitManualBandMode`]. The LTE bitmap is ten
 bytes, so eighty is every band it can name.
 */
#define SAMSUNG_SIT_MAX_BANDS 80

/*
 Payload slot in a [`SamsungSitManualBandMode`]: the 0x0730 response's own 87
 bytes, which the setters build a request from.
 */
#define SAMSUNG_SIT_MAX_BAND_PAYLOAD 87

/*
 Buffer a caller must provide to `samsung_sit_parse_software_version`, and
 the exact length `samsung_sit_build_oem_config` wants back.
 */
#define SAMSUNG_SIT_SOFTWARE_VERSION_LEN 2

/*
 PDU slot of a [`SamsungSitSmsDeliver`]. Both deliver indications are fixed
 frames whose PDU cannot exceed this; a literal so it reaches the header.
 */
#define SAMSUNG_SIT_MAX_SMS_PDU 244

/*
 Data slot of a [`SamsungSitSimIoResponse`]. A literal so it reaches the
 generated header; the assert keeps it locked to the codec's own maximum.
 */
#define SAMSUNG_SIT_MAX_SIM_IO_DATA 512

/*
 Stands in for an absent cause; no 3GPP cause uses it, and it keeps the
 "absent" case out of the valid 0..=255 range.
 */
#define SAMSUNG_SIT_CAUSE_NONE 65535

/*
 The wire has three P-CSCF slots per family, so a C caller never needs more.
 */
#define SAMSUNG_SIT_PCSCF_MAX 3

/*
 Result code returned by every FFI entry point. `Ok` is 0; the rest mirror
 [`SitError`], with three extra codes for FFI-boundary faults.
 */
typedef enum {
    SAMSUNG_SIT_STATUS_OK = 0,
    SAMSUNG_SIT_STATUS_APN_REQUIRED = 1,
    SAMSUNG_SIT_STATUS_ARG_TOO_LONG = 2,
    SAMSUNG_SIT_STATUS_ARG_OUT_OF_RANGE = 3,
    SAMSUNG_SIT_STATUS_UNEXPECTED_MESSAGE = 4,
    SAMSUNG_SIT_STATUS_NOT_A_RESPONSE = 5,
    SAMSUNG_SIT_STATUS_NOT_AN_INDICATION = 6,
    /*
     The CP rejected the request; its status byte said so.
     */
    SAMSUNG_SIT_STATUS_CP_STATUS = 7,
    SAMSUNG_SIT_STATUS_TRUNCATED = 8,
    SAMSUNG_SIT_STATUS_TOO_MANY_SLOTS = 9,
    SAMSUNG_SIT_STATUS_FIELD_TOO_LONG = 10,
    SAMSUNG_SIT_STATUS_UNSUPPORTED = 11,
    SAMSUNG_SIT_STATUS_MALFORMED = 12,
    SAMSUNG_SIT_STATUS_BINRW = 13,
    /*
     A required pointer argument was null.
     */
    SAMSUNG_SIT_STATUS_NULL_POINTER = 14,
    /*
     A C string argument was not valid UTF-8.
     */
    SAMSUNG_SIT_STATUS_UTF8 = 15,
} SamsungSitStatus;

/*
 Radio power state exposed to C.
 */
typedef enum {
    SAMSUNG_SIT_RADIO_STATE_UNKNOWN = 0,
    SAMSUNG_SIT_RADIO_STATE_OFF = 1,
    SAMSUNG_SIT_RADIO_STATE_ON = 2,
} SamsungSitRadioState;

/*
 Address families to ask the network for in a data context. The values are
 the CP's own (`IP`, `IPV6`, `IPV4V6`), so they also match the `addr_type` a
 data-call response reports back.
 */
typedef enum {
    SAMSUNG_SIT_PDP_TYPE_IPV4 = 1,
    SAMSUNG_SIT_PDP_TYPE_IPV6 = 2,
    SAMSUNG_SIT_PDP_TYPE_IPV4V6 = 3,
} SamsungSitPdpType;

/*
 Why a data call is being torn down. `PdpReset` is the RIL's own
 `DEACT_REASON_PDP_RESET`, which a context the CP refuses to drop normally
 does respond to.
 */
typedef enum {
    SAMSUNG_SIT_DEACT_REASON_NORMAL = 0,
    SAMSUNG_SIT_DEACT_REASON_PDP_RESET = 2,
} SamsungSitDeactReason;

/*
 How the CP is choosing a network: the CP's own numbering.
 */
typedef enum {
    SAMSUNG_SIT_NETWORK_SELECTION_MODE_AUTOMATIC = 0,
    SAMSUNG_SIT_NETWORK_SELECTION_MODE_MANUAL = 1,
} SamsungSitNetworkSelectionMode;

/*
 How an elementary file is organised, from a `GET_RESPONSE`.
 */
typedef enum {
    SAMSUNG_SIT_EF_STRUCTURE_TRANSPARENT = 0,
    SAMSUNG_SIT_EF_STRUCTURE_LINEAR_FIXED = 1,
    SAMSUNG_SIT_EF_STRUCTURE_CYCLIC = 2,
} SamsungSitEfStructure;

/*
 Credentials for an APN, for the three requests that name one.

 Pass NULL wherever this is accepted to send none, which is the ordinary
 case. `user` and `password` may each be NULL independently and are treated
 as empty. `auth_type` is the CP's own numbering -- 0 none, 1 PAP, 2 CHAP,
 3 either -- and anything outside that range is rejected rather than
 silently clamped, so a caller passing Android's "unknown" (-1) hears about
 it instead of quietly authenticating with nothing.
 */
typedef struct {
    uint8_t auth_type;
    const char *user;
    const char *password;
} SamsungSitApnAuth;

/*
 Per-RAT band lists from `GET_MANUAL_BAND_MODE`, plus the request payload the
 setters need. Band numbers are 3GPP, not the codec's bit positions.

 `payload` is the response's own 87 bytes, kept so a caller can hand it back
 to `samsung_sit_band_payload_*` -- the request is built *from* a read, since
 the supported block is the CP's report of the part and not ours to invent.
 */
typedef struct {
    uint8_t manual_mode;
    uint8_t supported_lte_len;
    uint16_t supported_lte[SAMSUNG_SIT_MAX_BANDS];
    uint8_t supported_wcdma_len;
    uint16_t supported_wcdma[SAMSUNG_SIT_MAX_BANDS];
    uint8_t current_lte_len;
    uint16_t current_lte[SAMSUNG_SIT_MAX_BANDS];
    uint8_t current_wcdma_len;
    uint16_t current_wcdma[SAMSUNG_SIT_MAX_BANDS];
    uint8_t payload[SAMSUNG_SIT_MAX_BAND_PAYLOAD];
    size_t payload_len;
} SamsungSitManualBandMode;

/*
 Input mapping entry for `samsung_sit_build_set_logical_slot_mapping`.
 */
typedef struct {
    uint8_t physical_slot_id;
    uint8_t port_id;
} SamsungSitLogicalSlotMapping;

/*
 Radio generations the CP may use. Each field is a C boolean (0 or 1).
 */
typedef struct {
    uint8_t gsm;
    uint8_t umts;
    uint8_t lte;
    uint8_t nr;
} SamsungSitNetworkGenerations;

/*
 The CP's version block. Every field is a NUL-terminated string, empty when
 the CP does not report it.
 */
typedef struct {
    char sw_ver[SAMSUNG_SIT_MAX_VERSION_FIELD];
    char hw_ver[SAMSUNG_SIT_MAX_VERSION_FIELD];
    char rf_cal_date[SAMSUNG_SIT_MAX_VERSION_FIELD];
    char prod_code[SAMSUNG_SIT_MAX_VERSION_FIELD];
    char model_id[SAMSUNG_SIT_MAX_VERSION_FIELD];
    char cp_chipset[SAMSUNG_SIT_MAX_VERSION_FIELD];
} SamsungSitBaseBandVersion;

/*
 The struct versions the CP announced in its `SET_DEVICE_INFO` reply, with
 the codec's verdict on each. A version of 0 means the CP did not name that
 layout, which is not an error and counts as supported: a layout it stays
 quiet about is one it has made no claim about.
 */
typedef struct {
    uint8_t cell_info;
    uint8_t cell_identity;
    uint8_t signal_strength;
    /*
     Zero when this codec has no parser for the announced version.
     */
    uint8_t cell_info_supported;
    uint8_t cell_identity_supported;
    uint8_t signal_strength_supported;
} SamsungSitStructVersions;

typedef struct {
    uint8_t app_type;
    uint8_t aid_len;
    uint8_t aid[16];
    uint8_t pin1_state;
    uint8_t pin2_state;
    uint8_t pin1_retries;
    uint8_t puk1_retries;
    uint8_t pin2_retries;
    uint8_t puk2_retries;
    uint8_t app_state;
} SamsungSitSimApp;

/*
 The card, its applications and its identifiers. `atr`/`iccid`/`eid` are
 length-prefixed fixed slots; ICCID and EID are BCD with swapped nibbles.
 */
typedef struct {
    uint8_t card_state;
    uint8_t universal_pin_state;
    uint8_t present;
    /*
     Applications the card reports, capped at [`MAX_APPS`].
     */
    uint8_t app_count;
    SamsungSitSimApp apps[SAMSUNG_SIT_MAX_SIM_APPS];
    uint8_t atr_len;
    uint8_t atr[33];
    uint8_t iccid_len;
    uint8_t iccid[10];
    uint8_t eid_len;
    uint8_t eid[16];
} SamsungSitSimStatus;

/*
 A delivered SMS: the TPDU as it arrived, plus which transport carried it.
 */
typedef struct {
    uint8_t format;
    /*
     Non-zero when it came over IMS, which selects the ack to answer with.
     */
    uint8_t over_ims;
    /*
     Non-zero when this is a delivery report rather than a message.
     */
    uint8_t status_report;
    uint16_t pdu_len;
    uint8_t pdu[SAMSUNG_SIT_MAX_SMS_PDU];
} SamsungSitSmsDeliver;

/*
 What a `GET_RESPONSE` says about a file. `record_len`/`record_count` are
 zero for a transparent file; `has_file_id` says whether the card named it.
 */
typedef struct {
    SamsungSitEfStructure structure;
    uint8_t has_file_id;
    uint16_t file_id;
    uint16_t size;
    uint8_t record_len;
    uint8_t record_count;
} SamsungSitFileControlParameters;

/*
 A `SIM_IO` reply: the card's status word and the bytes it returned.
 */
typedef struct {
    uint8_t sw1;
    uint8_t sw2;
    /*
     Non-zero when the status word says the card handled the command.
     */
    uint8_t success;
    uint16_t data_len;
    uint8_t data[SAMSUNG_SIT_MAX_SIM_IO_DATA];
} SamsungSitSimIoResponse;

typedef struct {
    uint8_t state;
    uint8_t radio_technology;
    uint8_t registered;
} SamsungSitRegistration;

/*
 The last NITZ the CP received. The timestamp is UTC and `age_ms` says how
 long ago it arrived, so the network's current time is the two added
 together; `timezone_quarter_hours` is the network's offset from UTC.
 */
typedef struct {
    /*
     Zero when the CP holds no network time yet -- every other field then
     reads zero as well. Not an error: an unattached CP simply has nothing to
     report.
     */
    uint8_t valid;
    uint16_t year;
    /*
     1-12.
     */
    uint8_t month;
    uint8_t day;
    uint8_t hour;
    uint8_t minute;
    uint8_t second;
    int8_t timezone_quarter_hours;
    uint8_t daylight_saving_hours;
    /*
     ISO day of week: 1 = Monday.
     */
    uint8_t day_of_week;
    char plmn[7];
    uint64_t age_ms;
} SamsungSitNitzTime;

typedef struct {
    char plmn[7];
    char operator_short[33];
    char operator_long[65];
} SamsungSitOperator;

/*
 A network's refusal of an attach, from `REGISTRATION_FAILED` (0x074a).
 `cause` and `additional_cause` use `SAMSUNG_SIT_CAUSE_NONE` when the CP
 reports none.
 */
typedef struct {
    char plmn[7];
    uint8_t circuit_switched;
    uint8_t packet_switched;
    uint16_t cause;
    uint16_t additional_cause;
    /*
     The network is asking for a fresh attach rather than refusing outright.
     */
    uint8_t retryable;
} SamsungSitRegistrationFailure;

typedef struct {
    uint8_t version;
    uint16_t rat_mask;
    uint8_t has_gsm;
    int32_t gsm_signal_strength;
    int32_t gsm_bit_error_rate;
    int32_t gsm_timing_advance;
    uint8_t has_wcdma;
    int32_t wcdma_signal_strength;
    int32_t wcdma_bit_error_rate;
    int32_t wcdma_rscp;
    int32_t wcdma_ecno;
    uint8_t has_lte;
    int32_t lte_signal_strength;
    int32_t lte_rsrp;
    int32_t lte_rsrq;
    int32_t lte_rssnr;
    int32_t lte_cqi_table_index;
    int32_t lte_cqi;
    int32_t lte_timing_advance;
    uint8_t has_nr5g;
    int32_t nr5g_ss_rsrp;
    int32_t nr5g_ss_rsrq;
    int32_t nr5g_ss_sinr;
    int32_t nr5g_csi_rsrp;
    int32_t nr5g_csi_rsrq;
    int32_t nr5g_csi_sinr;
    int32_t nr5g_timing_advance;
} SamsungSitSignal;

/*
 An address slot carrying either or both families (binary octets). The caller
 formats these into whatever string form it needs.
 */
typedef struct {
    uint8_t has_v4;
    uint8_t v4[4];
    uint8_t has_v6;
    uint8_t v6[16];
} SamsungSitIpPair;

typedef struct {
    uint16_t cause;
    uint8_t cid;
    uint8_t active;
    SamsungSitIpPair address;
    SamsungSitIpPair dns[2];
    uint8_t pcscf_v4_count;
    uint8_t pcscf_v4[SAMSUNG_SIT_PCSCF_MAX][4];
    uint8_t pcscf_v6_count;
    uint8_t pcscf_v6[SAMSUNG_SIT_PCSCF_MAX][16];
    uint32_t mtu;
} SamsungSitDataCall;

typedef struct {
    char iccid[21];
    char imsi[16];
} SamsungSitCarrierSimInfo;

typedef struct {
    uint8_t iccid_len;
    uint8_t iccid[10];
    uint8_t logical_slot_id;
    uint8_t state;
} SamsungSitSimPort;

typedef struct {
    uint8_t card_state;
    uint8_t atr_len;
    uint8_t atr[33];
    uint8_t eid_len;
    uint8_t eid[16];
    uint8_t port_count;
    SamsungSitSimPort ports[SAMSUNG_SIT_MAX_SIM_PORTS];
} SamsungSitSimSlot;

typedef struct {
    uint8_t legacy;
    uint8_t slot_count;
    SamsungSitSimSlot slots[SAMSUNG_SIT_MAX_SIM_SLOTS];
} SamsungSitSimSlotStatus;

typedef struct {
    uint8_t registered;
    uint8_t connection_status;
    char operator_id[7];
    uint32_t ci;
    uint32_t physical_ci;
    uint32_t tac;
    uint32_t earfcn;
    uint32_t bandwidth;
    int32_t rsrp;
    int32_t rsrq;
    int32_t rssnr;
    int32_t timing_advance;
} SamsungSitCellInfoLte;

/*
 One entry of a `GET_CALL_LIST` response.

 `state` is the raw `RIL_CallState` rather than a shim-local enum: the wire
 values are the stock RIL ones (0 ACTIVE, 1 HOLDING, 2 DIALING, 3 ALERTING,
 4 INCOMING, 5 WAITING) and map straight onto `MMCallState`, so re-encoding
 them here would only add a lossy hop for codes we do not model.
 */
typedef struct {
    uint32_t state;
    uint32_t index;
    /*
     1 for a mobile-terminated (incoming) call, 0 for mobile-originated.
     */
    uint8_t incoming;
    /*
     NUL-terminated; the DIAL field caps the number at 82 digits.
     */
    char number[84];
} SamsungSitCall;

typedef struct {
    /*
     NUL-terminated PLMN digits (MCC+MNC).
     */
    char plmn[7];
    /*
     1 on the PLMN the CP is currently registered on.
     */
    uint8_t serving;
    /*
     Raw scan RAT id; 2 is LTE (`SAMSUNG_SIT_SCAN_RAT_LTE`).
     */
    uint8_t rat;
} SamsungSitScannedNetwork;

/*
 One NR cell record. Under EN-DC these arrive alongside the LTE records, so an
 empty array means the CP is not reporting any NR cell in reach.
 */
typedef struct {
    uint8_t registered;
    uint8_t connection_status;
    char operator_id[7];
    /*
     NR Cell Identity, 36-bit.
     */
    uint64_t nci;
    uint32_t physical_ci;
    uint32_t tac;
    uint32_t nrarfcn;
    int32_t ss_rsrp;
    int32_t ss_rsrq;
    int32_t ss_sinr;
    int32_t csi_rsrp;
    int32_t csi_rsrq;
    int32_t csi_sinr;
} SamsungSitCellInfoNr;

#ifdef __cplusplus
extern "C" {
#endif // __cplusplus

/*
 The full text of the last codec error on this thread, or null if none. The
 pointer is owned by the shim and valid only until the next call on this
 thread; copy it before then.
 */
const char *samsung_sit_last_error_message(void);

/*
 A static, human-readable name for a status code (never null).
 */
const char *samsung_sit_status_name(SamsungSitStatus status);

/*
 Free a buffer produced by a `samsung_sit_build_*` function.
 */
void samsung_sit_buf_free(uint8_t *ptr, size_t len);

/*
 Peek the declared total length of a (possibly partial) frame, for stream
 reassembly. Needs at least the 8-byte header.
 */
SamsungSitStatus samsung_sit_frame_peek_length(const uint8_t *data,
                                               size_t len,
                                               uint16_t *out_length);

/*
 Wrap an arbitrary body in the 8-byte SIT request header.
 */
SamsungSitStatus samsung_sit_build_request(uint16_t id,
                                           uint16_t token,
                                           const uint8_t *body,
                                           size_t body_len,
                                           uint8_t **out,
                                           size_t *out_len);

/*
 Build `GET_BASE_BAND_VERSION` (0x0901). The selector is mandatory; pass
 SAMSUNG_SIT_VERSION_ALL_FIELDS unless there is a reason not to.
 */
SamsungSitStatus samsung_sit_build_get_base_band_version(uint16_t token,
                                                         uint8_t selector,
                                                         uint8_t **out,
                                                         size_t *out_len);

SamsungSitStatus samsung_sit_build_query(uint16_t id,
                                         uint16_t token,
                                         uint8_t **out,
                                         size_t *out_len);

SamsungSitStatus samsung_sit_build_set_radio_power(uint16_t token,
                                                   SamsungSitRadioState state,
                                                   uint8_t **out,
                                                   size_t *out_len);

SamsungSitStatus samsung_sit_build_set_preferred_modem(uint16_t token,
                                                       uint8_t modem_index,
                                                       uint8_t **out,
                                                       size_t *out_len);

SamsungSitStatus samsung_sit_build_set_data_profile(uint16_t token,
                                                    const char *apn,
                                                    SamsungSitPdpType pdp,
                                                    uint32_t apn_types,
                                                    const SamsungSitApnAuth *auth,
                                                    uint8_t **out,
                                                    size_t *out_len);

SamsungSitStatus samsung_sit_build_set_initial_attach_apn(uint16_t token,
                                                          const char *apn,
                                                          SamsungSitPdpType pdp,
                                                          const SamsungSitApnAuth *auth,
                                                          uint8_t **out,
                                                          size_t *out_len);

SamsungSitStatus samsung_sit_build_setup_data_call(uint16_t token,
                                                   uint8_t cid,
                                                   const char *apn,
                                                   SamsungSitPdpType pdp,
                                                   uint32_t apn_types,
                                                   const SamsungSitApnAuth *auth,
                                                   uint8_t **out,
                                                   size_t *out_len);

SamsungSitStatus samsung_sit_build_deactivate_data_call(uint16_t token,
                                                        uint8_t cid,
                                                        SamsungSitDeactReason reason,
                                                        uint8_t **out,
                                                        size_t *out_len);

SamsungSitStatus samsung_sit_build_get_data_call_list(uint16_t token,
                                                      uint8_t **out,
                                                      size_t *out_len);

SamsungSitStatus samsung_sit_build_set_fast_dormancy_info(uint16_t token,
                                                          uint8_t **out,
                                                          size_t *out_len);

SamsungSitStatus samsung_sit_build_set_indication_filter(uint16_t token,
                                                         uint32_t filter,
                                                         uint8_t **out,
                                                         size_t *out_len);

/*
 `screen_on` is a boolean: nonzero = screen on.
 */
SamsungSitStatus samsung_sit_build_set_screen_state(uint16_t token,
                                                    uint8_t screen_on,
                                                    uint8_t **out,
                                                    size_t *out_len);

/*
 `year` is the full year (1900..=2155) and `month` is 1-12; the C caller
 supplies the decomposed calendar fields, in *local* time. Both are rebased
 on the wire (year against 1900, month against zero).
 */
SamsungSitStatus samsung_sit_build_set_ap_system_time(uint16_t token,
                                                      uint16_t year,
                                                      uint8_t month,
                                                      uint8_t day,
                                                      uint8_t hour,
                                                      uint8_t minute,
                                                      uint8_t second,
                                                      uint8_t **out,
                                                      size_t *out_len);

/*
 `software_version` is the CP firmware's two-digit software version, as
 `samsung_sit_parse_software_version` reads it out of a `GET_IMEISV` reply.
 */
SamsungSitStatus samsung_sit_build_oem_config(uint16_t token,
                                              const char *software_version,
                                              uint8_t **out,
                                              size_t *out_len);

/*
 Build a `SET_MANUAL_BAND_MODE` (0x0731) restricting the modem to exactly
 `lte` and `wcdma`, or -- when both are empty -- lifting any restriction.

 Everything not named is cleared: this is a "use exactly these" setter, not
 a per-RAT overlay. `mode` must come from
 `samsung_sit_parse_manual_band_mode`, because the request is built *from* a
 read. Band numbers are 3GPP; one the part does not support is refused.
 */
SamsungSitStatus samsung_sit_build_set_manual_band_mode(uint16_t token,
                                                        const SamsungSitManualBandMode *mode,
                                                        const uint16_t *lte,
                                                        size_t lte_len,
                                                        const uint16_t *wcdma,
                                                        size_t wcdma_len,
                                                        uint8_t **out,
                                                        size_t *out_len);

SamsungSitStatus samsung_sit_build_set_modem_config(uint16_t token, uint8_t **out, size_t *out_len);

SamsungSitStatus samsung_sit_build_device_info(uint16_t token,
                                               const char *model,
                                               const char *build,
                                               const char *codename,
                                               uint8_t **out,
                                               size_t *out_len);

/*
 `sha1` must point to [`sit::SHA1_LEN`] (20) bytes.
 */
SamsungSitStatus samsung_sit_build_carrier_manifest(uint16_t token,
                                                    const char *directory,
                                                    const uint8_t *sha1,
                                                    uint8_t **out,
                                                    size_t *out_len);

/*
 `mappings` points to `count` entries (1..=4).
 */
SamsungSitStatus samsung_sit_build_set_logical_slot_mapping(uint16_t token,
                                                            const SamsungSitLogicalSlotMapping *mappings,
                                                            size_t count,
                                                            uint8_t **out,
                                                            size_t *out_len);

/*
 Build a `DIAL` (0x0001) request. `number` is a NUL-terminated dial string;
 a leading `+` is kept and selects the international TON. Voice call type.
 */
SamsungSitStatus samsung_sit_build_dial(uint16_t token,
                                        const char *number,
                                        uint8_t **out,
                                        size_t *out_len);

/*
 Build an `ANSWER` (0x0004) request: header only, no payload.
 */
SamsungSitStatus samsung_sit_build_answer(uint16_t token, uint8_t **out, size_t *out_len);

/*
 Build a `HANGUP` (0x0008) request for one call id.
 */
SamsungSitStatus samsung_sit_build_hangup(uint16_t token,
                                          uint32_t call_id,
                                          uint8_t **out,
                                          size_t *out_len);

/*
 Build a `GET_CALL_LIST` (0x0000) request; the response carries the list.
 */
SamsungSitStatus samsung_sit_build_get_call_list(uint16_t token, uint8_t **out, size_t *out_len);

/*
 Build a `SET_NETWORK_SELECTION_AUTO` (0x0704) request: header only.
 */
SamsungSitStatus samsung_sit_build_set_network_selection_auto(uint16_t token,
                                                              uint8_t **out,
                                                              size_t *out_len);

/*
 Build a `SET_NETWORK_SELECTION_MANUAL` (0x0705) request for one PLMN on one
 radio technology (the registration `rat` numbering, e.g. 14 = LTE).
 */
SamsungSitStatus samsung_sit_build_set_network_selection_manual(uint16_t token,
                                                                const char *plmn,
                                                                uint8_t rat,
                                                                uint8_t **out,
                                                                size_t *out_len);

/*
 Build a `NETWORK_SCAN` (0x0734) request that starts a PLMN search. Results
 arrive as `NET_SCAN_RESULT` (0x0736) indications.
 */
SamsungSitStatus samsung_sit_build_start_network_scan(uint16_t token,
                                                      uint8_t **out,
                                                      size_t *out_len);

/*
 Build a `NETWORK_SCAN` (0x0734) request that stops a running search.
 */
SamsungSitStatus samsung_sit_build_stop_network_scan(uint16_t token,
                                                     uint8_t **out,
                                                     size_t *out_len);

/*
 Build a `GET_ALLOWED_NETWORK_TYPE_BITMAP` (0x0750) request.
 */
SamsungSitStatus samsung_sit_build_get_allowed_network_type_bitmap(uint16_t token,
                                                                   uint8_t **out,
                                                                   size_t *out_len);

/*
 Build a `SET_ALLOWED_NETWORK_TYPE_BITMAP` (0x074f) request from the radio
 generations to allow. Rejects an empty set.
 */
SamsungSitStatus samsung_sit_build_set_allowed_network_type_bitmap(uint16_t token,
                                                                   SamsungSitNetworkGenerations generations,
                                                                   uint8_t **out,
                                                                   size_t *out_len);

/*
 Build a `GET_FACILITY_LOCK` (0x0209) request for one facility code.
 */
SamsungSitStatus samsung_sit_build_get_facility_lock(uint16_t token,
                                                     uint8_t facility,
                                                     uint8_t **out,
                                                     size_t *out_len);

/*
 Build a send request: `SEND_SMS` (0x0100), `SEND_SMS_EXPECT_MORE` (0x0101)
 when more parts of the same message follow, or the IMS `SEND_SMS` (0x0d1b)
 when `over_ims` is set.

 `smsc` is the TS 23.040 service-centre field as
 `samsung_sit_parse_smsc_address` returns it, and may be NULL with a zero
 length to let the CP use the card's own. `tpdu` is passed to the network
 untouched.
 */
SamsungSitStatus samsung_sit_build_send_sms(uint16_t token,
                                            const uint8_t *smsc,
                                            size_t smsc_len,
                                            const uint8_t *tpdu,
                                            size_t tpdu_len,
                                            uint8_t expect_more,
                                            uint8_t over_ims,
                                            uint8_t **out,
                                            size_t *out_len);

/*
 Build the acknowledgement a delivered message must be answered with, on the
 transport that delivered it. Only the success case exists; see the codec.
 */
SamsungSitStatus samsung_sit_build_sms_ack(uint16_t token,
                                           uint8_t over_ims,
                                           uint8_t **out,
                                           size_t *out_len);

/*
 Build a `GET_SMSC_ADDRESS` (0x0108) query.
 */
SamsungSitStatus samsung_sit_build_get_smsc_address(uint16_t token, uint8_t **out, size_t *out_len);

/*
 Build a `SIM_IO` (0x0208) request -- one elementary-file access, the fields
 of `+CRSM`.

 `path` is the chain of file ids from the MF down to the file's parent (e.g.
 `{0x3f00, 0x7fff}`), `data` is only used by the update commands, and `aid`
 selects the application. `path`, `data` and `aid` may each be NULL with a
 zero length; the CP resolves the file without the path and without the AID.
 */
SamsungSitStatus samsung_sit_build_sim_io(uint16_t token,
                                          uint8_t command,
                                          uint16_t file_id,
                                          const uint16_t *path,
                                          size_t path_len,
                                          uint8_t p1,
                                          uint8_t p2,
                                          uint8_t p3,
                                          const uint8_t *data,
                                          size_t data_len,
                                          const uint8_t *aid,
                                          size_t aid_len,
                                          uint8_t **out,
                                          size_t *out_len);

/*
 Parse a `GET_RC_NETWORK_TYPE` (0x0718) response: the generations the modem
 has, as opposed to the ones it is currently allowed to use.
 */
SamsungSitStatus samsung_sit_parse_radio_capability(const uint8_t *data,
                                                    size_t len,
                                                    SamsungSitNetworkGenerations *out);

/*
 Parse a `GET_BASE_BAND_VERSION` (0x0901) response. Fields the CP does not
 report come back as empty strings rather than as an error.
 */
SamsungSitStatus samsung_sit_parse_base_band_version(const uint8_t *data,
                                                     size_t len,
                                                     SamsungSitBaseBandVersion *out);

/*
 Parse a `GET_MANUAL_BAND_MODE` (0x0730) response into the per-RAT band lists
 and the payload the setters build a request from.
 */
SamsungSitStatus samsung_sit_parse_manual_band_mode(const uint8_t *data,
                                                    size_t len,
                                                    SamsungSitManualBandMode *out);

/*
 Parse a `SET_DEVICE_INFO` (0x0922) response: the struct versions the CP
 announces for cell-info, cell-identity and signal-strength.
 */
SamsungSitStatus samsung_sit_parse_struct_versions(const uint8_t *data,
                                                   size_t len,
                                                   SamsungSitStructVersions *out);

/*
 Parse a `QUERY_NETWORK_SELECTION_MODE` (0x0703) response: whether the CP is
 choosing a network by itself or has been pinned to one.
 */
SamsungSitStatus samsung_sit_parse_network_selection_mode(const uint8_t *data,
                                                          size_t len,
                                                          SamsungSitNetworkSelectionMode *out_mode);

SamsungSitStatus samsung_sit_parse_radio_state(const uint8_t *data,
                                               size_t len,
                                               SamsungSitRadioState *out_state);

SamsungSitStatus samsung_sit_parse_sim_status(const uint8_t *data,
                                              size_t len,
                                              SamsungSitSimStatus *out);

/*
 Parse a delivered SMS, from either transport's indication.
 */
SamsungSitStatus samsung_sit_parse_new_sms(const uint8_t *data,
                                           size_t len,
                                           SamsungSitSmsDeliver *out);

/*
 Parse the reply to any send request into the CP's message reference.
 */
SamsungSitStatus samsung_sit_parse_send_sms_result(const uint8_t *data,
                                                   size_t len,
                                                   uint32_t *out_reference);

/*
 Parse a `GET_SMSC_ADDRESS` reply into `out`/`out_len`, which must have room
 for SAMSUNG_SIT_MAX_SMSC_LEN bytes.
 */
SamsungSitStatus samsung_sit_parse_smsc_address(const uint8_t *data,
                                                size_t len,
                                                uint8_t *out,
                                                size_t *out_len);

/*
 Parse a `GET_IMEI` (0x0401) reply into `out`/`out_len`, which must have room
 for SAMSUNG_SIT_MAX_IMEI_LEN bytes. An unprovisioned IMEI is *not* an error:
 it comes back as `out_len == 0`.
 */
SamsungSitStatus samsung_sit_parse_imei(const uint8_t *data,
                                        size_t len,
                                        uint8_t *out,
                                        size_t *out_len);

/*
 Read the CP firmware's software version out of a `GET_IMEISV` (0x0402)
 reply: the two trailing digits, into `out`/`out_len`, which must have room
 for SAMSUNG_SIT_SOFTWARE_VERSION_LEN bytes. An unprovisioned CP is *not* an
 error: it comes back as `out_len == 0`.
 */
SamsungSitStatus samsung_sit_parse_software_version(const uint8_t *data,
                                                    size_t len,
                                                    uint8_t *out,
                                                    size_t *out_len);

/*
 Parse the File Control Parameters a `SIM_IO` GET_RESPONSE returned: the
 file's structure, size and (for a record file) record geometry. `data`/`len`
 are the response's *payload*, not a SIT frame.
 */
SamsungSitStatus samsung_sit_parse_file_control_parameters(const uint8_t *data,
                                                           size_t len,
                                                           SamsungSitFileControlParameters *out);

/*
 Parse a `SIM_IO` (0x0208) response. A card refusal is *not* an error here:
 it comes back as `success == 0` with the card's status word in `sw1`/`sw2`.
 */
SamsungSitStatus samsung_sit_parse_sim_io(const uint8_t *data,
                                          size_t len,
                                          SamsungSitSimIoResponse *out);

SamsungSitStatus samsung_sit_parse_registration(const uint8_t *data,
                                                size_t len,
                                                SamsungSitRegistration *out);

/*
 Parse a `GET_NITZ_TIME` (0x0955) response. A CP with no network time yet is
 *not* an error: it comes back as `valid == 0` with the rest zeroed.
 */
SamsungSitStatus samsung_sit_parse_nitz_time(const uint8_t *data,
                                             size_t len,
                                             SamsungSitNitzTime *out);

SamsungSitStatus samsung_sit_parse_operator(const uint8_t *data,
                                            size_t len,
                                            SamsungSitOperator *out);

/*
 Parse a `REGISTRATION_FAILED` (0x074a) indication: which PLMN refused the
 attach, for which domain, and the 3GPP cause it gave.
 */
SamsungSitStatus samsung_sit_parse_registration_failed(const uint8_t *data,
                                                       size_t len,
                                                       SamsungSitRegistrationFailure *out);

SamsungSitStatus samsung_sit_parse_signal(const uint8_t *data, size_t len, SamsungSitSignal *out);

/*
 Accepts both `SETUP_DATA_CALL` (0x0600) and `DATA_CALL_LIST_CHANGED` (0x0604),
 returning only the first (default) call of the message.

 TODO: remove once the ModemManager plugin routes every data-call message
 through [`samsung_sit_parse_data_call_list`] (it drops all but the first
 call, which is wrong for a `DATA_CALL_LIST_CHANGED` carrying several PDNs).
 */
SamsungSitStatus samsung_sit_parse_data_call(const uint8_t *data,
                                             size_t len,
                                             SamsungSitDataCall *out);

SamsungSitStatus samsung_sit_parse_carrier_sim_info(const uint8_t *data,
                                                    size_t len,
                                                    SamsungSitCarrierSimInfo *out);

SamsungSitStatus samsung_sit_parse_sim_slot_status(const uint8_t *data,
                                                   size_t len,
                                                   SamsungSitSimSlotStatus *out);

/*
 Parse the cell-info list into a heap array of `*out_count` LTE records
 (`*out_cells`), freed with [`samsung_sit_cell_info_list_free`]. An empty list
 yields a null pointer and a zero count.
 */
SamsungSitStatus samsung_sit_parse_cell_info_list(const uint8_t *data,
                                                  size_t len,
                                                  SamsungSitCellInfoLte **out_cells,
                                                  size_t *out_count);

/*
 Free an array returned by [`samsung_sit_parse_cell_info_list`].
 */
void samsung_sit_cell_info_list_free(SamsungSitCellInfoLte *ptr, size_t count);

/*
 Parse a `SETUP_DATA_CALL` (0x0600) response or `DATA_CALL_LIST_CHANGED`
 (0x0604) indication into a heap array of `*out_count` calls (`*out_calls`),
 freed with [`samsung_sit_data_call_list_free`]. A `DATA_CALL_LIST_CHANGED`
 may carry several PDNs (default + IMS/tethering); an empty list yields a null
 pointer and a zero count.
 */
SamsungSitStatus samsung_sit_parse_data_call_list(const uint8_t *data,
                                                  size_t len,
                                                  SamsungSitDataCall **out_calls,
                                                  size_t *out_count);

/*
 Free an array returned by [`samsung_sit_parse_data_call_list`].
 */
void samsung_sit_data_call_list_free(SamsungSitDataCall *ptr, size_t count);

/*
 Parse a `GET_CALL_LIST` response into a heap array of [`SamsungSitCall`].
 Free with `samsung_sit_call_list_free`. An empty list yields a null pointer
 and a zero count.
 */
SamsungSitStatus samsung_sit_parse_call_list(const uint8_t *data,
                                             size_t len,
                                             SamsungSitCall **out_calls,
                                             size_t *out_count);

/*
 Free an array returned by `samsung_sit_parse_call_list`.
 */
void samsung_sit_call_list_free(SamsungSitCall *ptr, size_t count);

/*
 Validate a `SET_NETWORK_SELECTION_MANUAL` ack. There is nothing to read out
 of it -- a refusal is the CP's status, reported as an error here (captured
 refusals carry 2 `GENERIC_FAILURE` and 7 `CANCELLED`).
 */
SamsungSitStatus samsung_sit_parse_network_selection_manual_ack(const uint8_t *data, size_t len);

/*
 Parse a `NET_SCAN_RESULT` (0x0736) indication into a heap array of
 `*out_count` networks (`*out_networks`), freed with
 [`samsung_sit_scanned_network_list_free`]. The CP repeats every network found
 so far in each batch, so callers should replace rather than accumulate. An
 empty batch yields a null pointer and a zero count.
 */
SamsungSitStatus samsung_sit_parse_net_scan_result(const uint8_t *data,
                                                   size_t len,
                                                   SamsungSitScannedNetwork **out_networks,
                                                   size_t *out_count);

/*
 Free an array returned by [`samsung_sit_parse_net_scan_result`].
 */
void samsung_sit_scanned_network_list_free(SamsungSitScannedNetwork *ptr, size_t count);

/*
 Parse a `GET_ALLOWED_NETWORK_TYPE_BITMAP` (0x0750) response into the radio
 generations the CP currently allows.
 */
SamsungSitStatus samsung_sit_parse_allowed_network_type_bitmap(const uint8_t *data,
                                                               size_t len,
                                                               SamsungSitNetworkGenerations *out);

/*
 Parse the NR (type-5) records of a cell-info response into a heap array of
 `*out_count` cells (`*out_cells`), freed with
 [`samsung_sit_nr_cell_info_list_free`]. The companion to
 [`samsung_sit_parse_cell_info_list`]: under EN-DC both views are populated,
 and an empty NR array means the CP reports no NR cell in reach.
 */
SamsungSitStatus samsung_sit_parse_nr_cell_info_list(const uint8_t *data,
                                                     size_t len,
                                                     SamsungSitCellInfoNr **out_cells,
                                                     size_t *out_count);

/*
 Free an array returned by [`samsung_sit_parse_nr_cell_info_list`].
 */
void samsung_sit_nr_cell_info_list_free(SamsungSitCellInfoNr *ptr, size_t count);

/*
 Parse a `GET_FACILITY_LOCK` (0x0209) response into `*out_locked`.
 */
SamsungSitStatus samsung_sit_parse_facility_lock(const uint8_t *data,
                                                 size_t len,
                                                 uint8_t *out_locked);

#ifdef __cplusplus
}  // extern "C"
#endif  // __cplusplus

#endif  /* SAMSUNG_SIT_FFI_H */
