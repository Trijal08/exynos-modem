/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 The exynos-modem authors */

/*
 * C ABI for the samsung-sit and samsung-aims codecs (Rust). GENERATED from the
 * #[repr(C)] types in ../src/ by build.rs (cbindgen) -- do not edit by hand.
 *
 * Two protocols, one shim. SIT and AIMS are separate codec crates because they
 * are separate protocols that merely share a pipe, but AIMS reports the same
 * error type, so it reuses the status codes, the error message and the byte
 * buffers here rather than duplicating them. Symbols are prefixed
 * samsung_sit_ or samsung_aims_ accordingly.
 *
 * GLib-free: builders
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
 Longest cell broadcast page a caller must have room for. A GSM CBS message
 is 88 bytes; the UMTS and LTE forms carry up to 1252, and the CP reports the
 length as a signed short, so this is the widest it can legitimately be.
 */
#define SAMSUNG_SIT_MAX_CBS_PAGE 1252

/*
 Most cell broadcast ranges the CP accepts, and so the most it can report.
 */
#define SAMSUNG_SIT_MAX_BROADCAST_RANGES 50

/*
 Data slot of a [`SamsungSitSimIoResponse`]. A literal so it reaches the
 generated header; the assert keeps it locked to the codec's own maximum.
 */
#define SAMSUNG_SIT_MAX_SIM_IO_DATA 512

/*
 Number field of a ring or a dial; the vendor's own cap.
 */
#define AIMS_MAX_NUMBER 514

/*
 P-Associated-URI list of a registration indication.
 */
#define AIMS_MAX_URIS 1001

/*
 Release-reason text of a registration indication.
 */
#define AIMS_MAX_REASON 257

/*
 Caller display name of a ring.
 */
#define AIMS_MAX_DISPLAY_NAME 130

/*
 SHA1, in bytes, as the CP is given it.
 */
#define SAMSUNG_CARRIER_SHA1_LEN 20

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
 Which of a [`SamsungAimsConfigEntry`]'s value fields carries the value. The
 wire has no type byte -- a reader needs the tag table -- so the caller has to
 say, exactly as the vendor's builder does.
 */
typedef enum {
    SAMSUNG_AIMS_VALUE_TYPE_INT = 0,
    SAMSUNG_AIMS_VALUE_TYPE_STR = 1,
    SAMSUNG_AIMS_VALUE_TYPE_BYTES = 2,
} SamsungAimsValueType;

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
 Which of the vendor's three `HIDDEN_MENU` pushes to take.

 Stock sends its configuration as three messages, not one, and the CP does
 not emit its registration indication while the link is idle -- so the
 three writes are part of the behaviour, not a detail of packaging.
 */
typedef enum {
    /*
     Everything but the identity extras: identity, timers, carrier block.
     */
    SAMSUNG_IMS_CONFIG_GROUP_FULL = 0,
    /*
     The identity extras alone (777, 778 with an ISIM, 782, 783).
     */
    SAMSUNG_IMS_CONFIG_GROUP_IDENTITY = 1,
    /*
     The carrier block alone.
     */
    SAMSUNG_IMS_CONFIG_GROUP_CARRIER = 2,
} SamsungImsConfigGroup;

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
 LTE voice-over-PS capability. Unknown is not an explicit network refusal.
 */
typedef enum {
    SAMSUNG_SIT_VOPS_SUPPORT_UNKNOWN = 0,
    SAMSUNG_SIT_VOPS_SUPPORT_UNSUPPORTED = 1,
    SAMSUNG_SIT_VOPS_SUPPORT_SUPPORTED = 2,
} SamsungSitVopsSupport;

/*
 The manifest a SIM resolved to. Opaque: it owns its strings. Freed with
 [`samsung_carrier_config_free`].
 */
typedef struct SamsungCarrierConfig SamsungCarrierConfig;

/*
 A resolved APN list. Opaque for the same reason as [`SamsungImsConfig`].
 Freed with [`samsung_ims_apn_list_free`].
 */
typedef struct SamsungImsApnList SamsungImsApnList;

/*
 A resolved configuration. Opaque: it owns the strings and blobs the entries
 point at. Freed with [`samsung_ims_config_free`].
 */
typedef struct SamsungImsConfig SamsungImsConfig;

/*
 One hidden-menu configuration entry.

 Only the field named by `value_type` is read. `str_value` must be a
 NUL-terminated UTF-8 string; `bytes_value`/`bytes_len` describe a readable
 buffer.
 */
typedef struct {
    uint16_t tag;
    SamsungAimsValueType value_type;
    uint32_t int_value;
    const char *str_value;
    const uint8_t *bytes_value;
    size_t bytes_len;
} SamsungAimsConfigEntry;

/*
 A set of frames a single logical request became. Freed with
 [`samsung_aims_frame_list_free`].
 */
typedef struct {
    uint8_t **frames;
    size_t *lens;
    size_t count;
} SamsungAimsFrameList;

/*
 The IMS PDN as `ADD_PDN_INFO` describes it.

 Addresses are the CP's own text form, NUL-terminated: `address_v4`/`v6` are
 what the data call was granted, and the P-CSCF lists come straight from its
 response. An empty or unset address string means "none" and is sent as all
 zeros. Only the cellular shape is modelled; Wi-Fi calling moves four blocks
 around and needs a capture we do not have.
 */
typedef struct {
    /*
     `ApnNetType`'s category: 0 internet, 1 emergency, 2 IMS, 3 RCS.
     */
    uint8_t category;
    /*
     Address families granted -- the data-call response's `addr_type`, not
     what was requested.
     */
    uint8_t ip_type;
    char address_v4[16];
    char address_v6[46];
    uint8_t pcscf_v4_count;
    char pcscf_v4[SAMSUNG_SIT_PCSCF_MAX][16];
    uint8_t pcscf_v6_count;
    char pcscf_v6[SAMSUNG_SIT_PCSCF_MAX][46];
    char dns_v4[2][16];
    char dns_v6[2][46];
} SamsungAimsPdnInfo;

/*
 A decoded `REGISTRATION` (0x0d05) indication.
 */
typedef struct {
    /*
     1 not registered, 2 registered; anything else is the CP's own value.
     */
    uint8_t state;
    uint8_t registered;
    uint8_t feature;
    uint32_t feature_bitmask;
    /*
     SIP status of the last attempt; 0 on success.
     */
    uint16_t status_code;
    /*
     P-Associated-URI list from the 200 OK, comma-separated as the CP sends
     it. Empty unless registered.
     */
    char uris[AIMS_MAX_URIS];
    char reason[AIMS_MAX_REASON];
} SamsungAimsRegistration;

/*
 A decoded `CALL_RING` (0x0d01) indication.
 */
typedef struct {
    uint16_t call_type;
    uint8_t call_id;
    /*
     The caller's number as presented; empty when withheld.
     */
    char number[AIMS_MAX_NUMBER];
    char display_name[AIMS_MAX_DISPLAY_NAME];
} SamsungAimsCallRing;

/*
 A decoded `CALL_STATUS` (0x0d04) indication.
 */
typedef struct {
    uint16_t call_type;
    uint8_t call_id;
    /*
     0 active, 1 holding, 2 dialing, 3 alerting, 4 incoming, 5 waiting,
     6 released, 7/8 held by MO/MT.
     */
    uint8_t state;
    uint8_t state_reason;
    /*
     Q.850 cause once released; the CP leaves 31 here while a call is up, so
     it only means anything on a release.
     */
    uint8_t end_cause;
    uint16_t media_direction;
    char connected_number[AIMS_MAX_NUMBER];
    /*
     Non-zero once this call is a conference, or a leg merged into one.
     */
    uint8_t multiparty;
    /*
     Parties in the conference; zero unless `multiparty`.
     */
    uint8_t user_count;
} SamsungAimsCallStatus;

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
 One inclusive range of cell broadcast message identifiers, and whether the
 CP should accept it. 4352-4356 are ETWS, 4370 onwards CMAS.
 */
typedef struct {
    uint16_t from_service_id;
    uint16_t to_service_id;
    uint8_t from_code_scheme;
    uint8_t to_code_scheme;
    /*
     Non-zero to accept this range.
     */
    uint8_t selected;
} SamsungSitBroadcastRange;

/*
 The SIM's identity, as the vendor resolvers match on it -- this one and
 the IMS one next door, which ignores the privilege access rule.

 The discriminators matter: several carriers share an MCCMNC and are told
 apart only by SPN, GID or an IMSI prefix. Every field is a NUL-terminated
 UTF-8 string, or null when the SIM does not carry it.
 */
typedef struct {
    const char *imsi;
    const char *iccid;
    const char *mccmnc;
    const char *spn;
    const char *gid1;
    const char *gid2;
    const char *privilege_access_rule;
    /*
     Non-zero when the card carries an ISIM application
     (AID `A000000087 1004`). Only the IMS resolver reads it: stock sends
     the IMS home domain for a card that has one and not otherwise.
     */
    uint8_t has_isim;
    /*
     EF_DOMAIN as the ISIM states it, or null when the card did not answer
     it; the resolver then derives the 3GPP default form.
     */
    const char *isim_domain;
} SamsungCarrierIdentity;

/*
 The device half of the SIP User-Agent. The carrier owns the template's
 shape; these fill its placeholders.

 Every field is a NUL-terminated UTF-8 string, or null for an empty one.
 */
typedef struct {
    const char *manufacturer;
    const char *model;
    /*
     Operating system as the User-Agent names it, plus its version.
     */
    const char *os_name;
    const char *os_version;
    /*
     Build/software identifier.
     */
    const char *software_version;
} SamsungImsDeviceIdentity;

/*
 One APN, in the CP's own numbering -- the database build has already done
 the conversion from Android's enums.
 */
typedef struct {
    /*
     The vendor's label, for logging. Never null.
     */
    const char *name;
    const char *apn;
    /*
     Type bitmask, Android's `ApnSetting` encoding.
     */
    uint32_t types;
    /*
     `1 << (radio tech - 1)`, Android's framework encoding. Zero is not
     "any": it declares a profile valid on no radio technology, and the IMS
     PDN is then refused with MATCH_ALL_RULE_NOT_ALLOWED (2253).
     */
    uint32_t bearers;
    uint8_t protocol;
    uint8_t roaming;
} SamsungImsApn;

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
    SamsungSitVopsSupport vops_support;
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
 `STACK_START_REQ` (0x0d39) -- bring the CP's IMS stack up.

 `stack_type` is the SIT port's stack, numbered from one, and `sim_status` is
 1 once the SIM is usable.
 */
SamsungSitStatus samsung_aims_build_stack_start(uint16_t token,
                                                uint8_t sim_status,
                                                uint8_t stack_type,
                                                uint8_t **out,
                                                size_t *out_len);

/*
 `STACK_STOP_REQ` (0x0d3a).
 */
SamsungSitStatus samsung_aims_build_stack_stop(uint16_t token,
                                               uint8_t sim_status,
                                               uint8_t stack_type,
                                               uint8_t **out,
                                               size_t *out_len);

/*
 `DEREGISTRATION` (0x0d06) -- leave the network before the stack stops, so it
 sees a REGISTER with `Expires: 0` rather than a silent disappearance.
 */
SamsungSitStatus samsung_aims_build_deregistration(uint16_t token, uint8_t **out, size_t *out_len);

/*
 `HIDDEN_MENU` (0x0d07) -- the CP's IMS configuration, including the SIP
 User-Agent it cannot invent.

 A set larger than one segment becomes several frames, all but the last
 flagged `more_expected`; send them in order. Free the result with
 [`samsung_aims_frame_list_free`]. Tokens run from `token` upwards, one per
 frame.
 Build `SET_GEO_LOCATION_INFO` (0x0d62): the emergency location the CP
 puts in an emergency INVITE. Stock sends one per stack at boot.

 `entity` is the presence URI and `country` an ISO 3166-1 alpha-2 code;
 either may be empty. The buffer is freed with `samsung_sit_buf_free`.

 # Safety
 `entity`/`country` must be NUL-terminated UTF-8; `out`/`out_len` writable.
 */
SamsungSitStatus samsung_aims_build_geo_location_info(uint16_t token,
                                                      const char *entity,
                                                      const char *country,
                                                      uint8_t **out,
                                                      size_t *out_len);

SamsungSitStatus samsung_aims_build_hidden_menu(uint16_t token,
                                                const SamsungAimsConfigEntry *entries,
                                                size_t n_entries,
                                                SamsungAimsFrameList *out);

/*
 Free a [`SamsungAimsFrameList`] and every frame in it.
 */
void samsung_aims_frame_list_free(SamsungAimsFrameList *list);

/*
 `ADD_PDN_INFO` (0x0d08) -- hand the IMS stack the PDN it registers over.
 */
SamsungSitStatus samsung_aims_build_add_pdn_info(uint16_t token,
                                                 const SamsungAimsPdnInfo *info,
                                                 uint8_t **out,
                                                 size_t *out_len);

/*
 `DIAL` (0x0d00). `clir` is 0 network default, 1 invocation, 2 suppression.
 */
SamsungSitStatus samsung_aims_build_dial(uint16_t token,
                                         const char *number,
                                         uint8_t clir,
                                         uint8_t **out,
                                         size_t *out_len);

/*
 `ANSWER` (0x0d02).
 */
SamsungSitStatus samsung_aims_build_answer(uint16_t token, uint8_t **out, size_t *out_len);

/*
 `HANGUP` (0x0d03). `reason` is the CP's release reason: 0 for an ordinary
 local hang-up, 2 for declining a ringing call.
 */
SamsungSitStatus samsung_aims_build_hangup(uint16_t token,
                                           uint8_t call_id,
                                           uint8_t reason,
                                           uint8_t **out,
                                           size_t *out_len);

/*
 `CALL_MANAGE` (0x0d09) -- hold, resume, or merge into a conference.

 `op` is 1 hold, 2 resume, 6 conference. A conference is addressed to call
 id 0xff, every call. The captured dialler holds the active call and only
 then sends the conference, so send the pair rather than the merge alone.
 */
SamsungSitStatus samsung_aims_build_call_manage(uint16_t token,
                                                uint8_t op,
                                                uint8_t call_id,
                                                uint8_t **out,
                                                size_t *out_len);

/*
 `CONF_CALL_ADD_REMOVE_USER` (0x0d12) -- add or drop one conference member
 while leaving the conference up for everybody else.

 `op` is 0 add, 1 remove. `conf_call_id` is the *conference's* call id, and
 the member is named by both its own call id and its number, because the
 vendor layout carries both.

 This is how a member is hung up one at a time. `samsung_aims_build_hangup`
 aimed at a swallowed leg is dropped by the CP without an answer, and aimed
 at the conference it ends the whole call.

 Only one participant per frame: that is all the captured dialler ever sent,
 and the count field is written accordingly.
 */
SamsungSitStatus samsung_aims_build_conf_call_add_remove_user(uint16_t token,
                                                              uint8_t op,
                                                              uint8_t conf_call_id,
                                                              uint8_t member_call_id,
                                                              const char *member_number,
                                                              uint8_t **out,
                                                              size_t *out_len);

/*
 `SEND_DTMF` (0x0d0a) -- press or release a DTMF key on an established call.

 `kind` is 0 for one self-timed tone, 1 for key down and 2 for key up.
 `digit` is the key's ASCII character, not its value: pass `'2'`, not 2.
 Both are rejected rather than guessed at when out of range.
 */
SamsungSitStatus samsung_aims_build_send_dtmf(uint16_t token,
                                              uint8_t call_id,
                                              uint8_t kind,
                                              uint8_t digit,
                                              uint8_t **out,
                                              size_t *out_len);

/*
 `MEDIA_STATE_IND` (0x0d30) -- tell the CP what a call's media is doing.

 An indication, not a request: the CP sends no response, and it dispatches
 on the header's type byte, so this cannot be sent through the ordinary
 request path.  `state` takes the values observed on Android: 2 just after
 the dial, 4 while alerting, 0 as the call becomes active, 6 at hangup.
 Any other value is rejected rather than guessed at.
 */
SamsungSitStatus samsung_aims_build_media_state_ind(uint8_t state, uint8_t **out, size_t *out_len);

/*
 `SET_FRAME_TIME` (0x0d0b) -- sent straight after the dial, before the call
 connects.  The payload is replayed from a capture; see the crate docs.
 */
SamsungSitStatus samsung_aims_build_set_frame_time(uint16_t token, uint8_t **out, size_t *out_len);

/*
 `SET_RTP_THRESHOLD` (0x0d72) -- sent as the call becomes active.
 */
SamsungSitStatus samsung_aims_build_set_rtp_threshold(uint16_t token,
                                                      uint8_t **out,
                                                      size_t *out_len);

/*
 Parse a `REGISTRATION` (0x0d05) indication.
 */
SamsungSitStatus samsung_aims_parse_registration(const uint8_t *data,
                                                 size_t len,
                                                 SamsungAimsRegistration *out);

/*
 Parse a `CALL_RING` (0x0d01) indication.
 */
SamsungSitStatus samsung_aims_parse_call_ring(const uint8_t *data,
                                              size_t len,
                                              SamsungAimsCallRing *out);

/*
 Parse a `CALL_STATUS` (0x0d04) indication.
 */
SamsungSitStatus samsung_aims_parse_call_status(const uint8_t *data,
                                                size_t len,
                                                SamsungAimsCallStatus *out);

/*
 A static name for an AIMS message id, or null for one outside the group.
 */
const char *samsung_aims_message_name(uint16_t id);

/*
 A static name for any message id either codec knows, or null.

 The single lookup every C consumer should use. SIT ids and AIMS ids share
 one number space, and the two tables live in different crates only because
 `samsung-aims` is built on `samsung-sit` and cannot be consulted from it --
 an accident of layering that callers should not have to know about. This is
 the one place that sees both, so it is the one place that joins them.
 */
const char *samsung_sit_message_name(uint16_t id);

/*
 Whether a message id belongs to the AIMS group at all, so a caller can route
 an indication without a table of its own. A C boolean, matching the rest of
 this ABI -- the header carries no <stdbool.h> and its consumers build as
 gnu89, where `bool` is not a keyword.
 */
uint8_t samsung_aims_is_aims_message(uint16_t id);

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
                                                    uint32_t bearers,
                                                    const SamsungSitApnAuth *auth,
                                                    uint8_t **out,
                                                    size_t *out_len);

/*
 `SET_DATA_PROFILE` with the carrier's roaming protocol named separately;
 see `build_set_data_profile_roaming`. The older symbol above copies the home
 protocol and is kept so nothing that links against it has to change.
 */
SamsungSitStatus samsung_sit_build_set_data_profile_roaming(uint16_t token,
                                                            const char *apn,
                                                            SamsungSitPdpType pdp,
                                                            SamsungSitPdpType roaming_pdp,
                                                            uint32_t apn_types,
                                                            uint32_t bearers,
                                                            const SamsungSitApnAuth *auth,
                                                            uint8_t **out,
                                                            size_t *out_len);

SamsungSitStatus samsung_sit_build_set_initial_attach_apn(uint16_t token,
                                                          const char *apn,
                                                          SamsungSitPdpType pdp,
                                                          const SamsungSitApnAuth *auth,
                                                          uint8_t **out,
                                                          size_t *out_len);

SamsungSitStatus samsung_sit_build_set_initial_attach_apn_for_stack(uint16_t token,
                                                                    uint8_t stack,
                                                                    const char *apn,
                                                                    SamsungSitPdpType pdp,
                                                                    uint8_t pcscf,
                                                                    const SamsungSitApnAuth *auth,
                                                                    uint8_t **out,
                                                                    size_t *out_len);

/*
 As `samsung_sit_build_set_initial_attach_apn_for_stack`, with the carrier's
 roaming protocol named separately. The older symbol stays, so nothing that
 links against it has to change.
 */
SamsungSitStatus samsung_sit_build_set_initial_attach_apn_roaming(uint16_t token,
                                                                  uint8_t stack,
                                                                  const char *apn,
                                                                  SamsungSitPdpType pdp,
                                                                  SamsungSitPdpType roaming_pdp,
                                                                  uint8_t pcscf,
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

SamsungSitStatus samsung_sit_build_set_modem_config_count(uint16_t token,
                                                          uint8_t count,
                                                          uint8_t **out,
                                                          size_t *out_len);

SamsungSitStatus samsung_sit_build_device_info(uint16_t token,
                                               const char *model,
                                               const char *build,
                                               const char *codename,
                                               uint8_t **out,
                                               size_t *out_len);

/*
 As `samsung_sit_build_device_info`, plus the fourth 32-byte field of 0x0922
 (a vendor software-version string; stock komodo sends `17`).

 A separate entry point rather than a signature change, so that an older
 ModemManager keeps linking against the same library.
 */
SamsungSitStatus samsung_sit_build_device_info_sw(uint16_t token,
                                                  const char *model,
                                                  const char *build,
                                                  const char *codename,
                                                  const char *sw_version,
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
 Build a `DTMF` (0x0003) request carrying a run of keypad digits.

 The self-timed burst form: the CP times each tone itself, so there is no
 release to pair with it. `digits` are the keys' ASCII characters -- pass
 "2012", not the values -- and at most 64 of them.
 */
SamsungSitStatus samsung_sit_build_dtmf(uint16_t token,
                                        const char *digits,
                                        uint8_t **out,
                                        size_t *out_len);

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
 As `samsung_sit_build_get_facility_lock`, naming the application via its
 AID (`aid_len` 0 keeps the old all-zero field).
 */
SamsungSitStatus samsung_sit_build_get_facility_lock_aid(uint16_t token,
                                                         uint8_t facility,
                                                         const uint8_t *aid,
                                                         size_t aid_len,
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
 Build a `GET_BROADCAST_SMS_CONFIG` (0x0105) query.
 */
SamsungSitStatus samsung_sit_build_get_broadcast_sms_config(uint16_t token,
                                                            uint8_t **out,
                                                            size_t *out_len);

/*
 Build a `SET_BROADCAST_SMS_CONFIG` (0x0106) accepting `ranges`, which must
 hold `count` entries and at most SAMSUNG_SIT_MAX_BROADCAST_RANGES of them.

 `mcc` is the country whose identifier assignment applies -- 0 when it is
 not known, which falls back to AOSP's default table. It matters: a
 category's identifier moves between countries, so the same `ranges` do not
 mean the same channels everywhere.

 Pass NULL for `ranges` (or `count == 0`) to send what that country accepts
 by default: real alerts on, tests and exercises off.

 Any other list is spelled out the way stock spells one out -- the given
 ranges accepted and every other identifier the country uses named and
 refused -- because all nineteen captured Android frames carry their
 refusals. `count` therefore bounds the input, not the frame.
 */
SamsungSitStatus samsung_sit_build_set_broadcast_sms_config(uint16_t token,
                                                            uint16_t mcc,
                                                            const SamsungSitBroadcastRange *ranges,
                                                            size_t count,
                                                            uint8_t **out,
                                                            size_t *out_len);

/*
 The `SET_BROADCAST_SMS_CONFIG` payload body a country accepts by default:
 a count byte then seven bytes per range, which is everything after the
 reserved word.

 For a caller that assembles the frame itself -- the boot-parity replay
 states payload bodies, not frames -- so that it and the CellBroadcast
 interface derive their channels from the same table instead of each
 carrying its own. `out` must have room for
 `1 + 7 * SAMSUNG_SIT_MAX_BROADCAST_RANGES` bytes. `mcc` of 0 means the
 country is not known yet and falls back to AOSP's default table.
 */
SamsungSitStatus samsung_sit_broadcast_config_body(uint16_t mcc, uint8_t *out, size_t *out_len);

/*
 Build an `SMS_BROADCAST_ACTIVATION` (0x0107).

 `activate` non-zero turns reception on. The wire value is inverted -- zero
 is on -- which is the downstream RIL's polarity and what the captured
 Android sends; the caller does not see that.
 */
SamsungSitStatus samsung_sit_build_sms_broadcast_activation(uint16_t token,
                                                            uint8_t activate,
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
 Resolve the carrier manifest for `identity` out of the `cfg.db` at
 `database_path`.

 The manifest file must be packaged beside the database: a name the CP
 cannot then be given is not a successful resolution, and the status says
 so rather than handing back a config that cannot be used.

 On `Ok` the handle is written to `out` and must be freed with
 [`samsung_carrier_config_free`]; on anything else `out` is untouched and
 `samsung_sit_last_error_message` says why.

 # Safety
 `database_path` must be a NUL-terminated UTF-8 string, `out` writable.
 */
SamsungSitStatus samsung_carrier_config_resolve(const char *database_path,
                                                const SamsungCarrierIdentity *identity,
                                                SamsungCarrierConfig **out);

/*
 The vendor's own carrier id.

 # Safety
 `config` must come from [`samsung_carrier_config_resolve`] and not yet be freed.
 */
uint32_t samsung_carrier_config_id(const SamsungCarrierConfig *config);

/*
 The carrier's name, for logging. Owned by `config`.

 # Safety
 As [`samsung_carrier_config_id`].
 */
const char *samsung_carrier_config_name(const SamsungCarrierConfig *config);

/*
 The manifest's SHA1 as lowercase hex -- the manifest file's own name.
 Owned by `config`.

 # Safety
 As [`samsung_carrier_config_id`].
 */
const char *samsung_carrier_config_sha1(const SamsungCarrierConfig *config);

/*
 The same SHA1 in bytes, which is the form the CP is given it in.
 [`SAMSUNG_CARRIER_SHA1_LEN`] of them, owned by `config`.

 # Safety
 As [`samsung_carrier_config_id`].
 */
const uint8_t *samsung_carrier_config_sha1_bytes(const SamsungCarrierConfig *config);

/*
 Where the manifest is on disk. Owned by `config`.

 # Safety
 As [`samsung_carrier_config_id`].
 */
const char *samsung_carrier_config_path(const SamsungCarrierConfig *config);

/*
 # Safety
 `config` must come from [`samsung_carrier_config_resolve`], and be freed once.
 */
void samsung_carrier_config_free(SamsungCarrierConfig *config);

/*
 Resolve the IMS configuration in `database_path` for `identity`, with
 `device` substituted into the carrier's User-Agent template.

 An unknown or absent SIM identity is not an error -- the database's
 carrier-neutral layer is returned instead. A database that cannot be read,
 or that has no default record either, is: the alternative is registering
 with another carrier's timers.

 On `Ok` the handle is written to `out` and must be freed with
 [`samsung_ims_config_free`]; on anything else `out` is untouched and
 `samsung_sit_last_error_message` says why.

 # Safety
 `database_path` must be a NUL-terminated UTF-8 string, `out` writable.
 */
SamsungSitStatus samsung_ims_config_resolve(const char *database_path,
                                            const SamsungImsDeviceIdentity *device,
                                            const SamsungCarrierIdentity *identity,
                                            SamsungImsConfig **out);

/*
 The entries, in the order they should reach the CP. Owned by `config` and
 valid until it is freed. Null with `*out_n_entries` zero if `config` is null.

 # Safety
 `config` must come from [`samsung_ims_config_resolve`] and not yet be freed.
 */
const SamsungAimsConfigEntry *samsung_ims_config_entries(const SamsungImsConfig *config,
                                                         size_t *out_n_entries);

/*
 The entries of one of the vendor's three pushes, in the order they should
 reach the CP. Owned by `config`; null with `*out_n` zero if `config` is
 null or `group` is out of range.

 # Safety
 As [`samsung_ims_config_entries`].
 */
const SamsungAimsConfigEntry *samsung_ims_config_group(const SamsungImsConfig *config,
                                                       SamsungImsConfigGroup group,
                                                       size_t *out_n_entries);

/*
 The presence URI for the emergency location document, or an empty string
 when the SIM gave no IMSI. Owned by `config`.

 # Safety
 As [`samsung_ims_config_entries`].
 */
const char *samsung_ims_config_geo_entity(const SamsungImsConfig *config);

/*
 ISO 3166-1 alpha-2 for the SIM's MCC, or an empty string. Owned by
 `config`.

 # Safety
 As [`samsung_ims_config_entries`].
 */
const char *samsung_ims_config_geo_country(const SamsungImsConfig *config);

/*
 Which carrier's overrides were applied, for logging. "default" if none.

 # Safety
 As [`samsung_ims_config_entries`].
 */
const char *samsung_ims_config_carrier(const SamsungImsConfig *config);

/*
 The assembled User-Agent. Worth logging on its own: it is the one value a
 network is known to reject a registration over.

 # Safety
 As [`samsung_ims_config_entries`].
 */
const char *samsung_ims_config_user_agent(const SamsungImsConfig *config);

/*
 # Safety
 `config` must come from [`samsung_ims_config_resolve`], and be freed once.
 */
void samsung_ims_config_free(SamsungImsConfig *config);

/*
 Resolve the carrier's APN list, in the vendor's own order, which is the
 order it should reach the CP in.

 Unlike the settings there is no default to fall back on: the carrier-neutral
 layer has no APNs of its own, and registering another carrier's would be
 worse than registering none. A SIM that resolves to no carrier therefore
 yields an empty list, not an error.

 # Safety
 `database_path` must be a NUL-terminated UTF-8 string, `out` writable.
 */
SamsungSitStatus samsung_ims_apns_resolve(const char *database_path,
                                          const SamsungCarrierIdentity *identity,
                                          SamsungImsApnList **out);

/*
 The APNs. Owned by `list` and valid until it is freed.

 # Safety
 `list` must come from [`samsung_ims_apns_resolve`] and not yet be freed.
 */
const SamsungImsApn *samsung_ims_apn_list_peek(const SamsungImsApnList *list, size_t *out_n_apns);

/*
 # Safety
 `list` must come from [`samsung_ims_apns_resolve`], and be freed once.
 */
void samsung_ims_apn_list_free(SamsungImsApnList *list);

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
 Parse a `NEW_BROADCAST_SMS` (0x0110) indication into `out`/`out_len`, which
 must have room for SAMSUNG_SIT_MAX_CBS_PAGE bytes.

 The page is a TS 23.041 CBS message, handed over untouched. A page longer
 than the buffer is an error rather than a truncation: half an emergency
 alert is worse than none.
 */
SamsungSitStatus samsung_sit_parse_new_broadcast_sms(const uint8_t *data,
                                                     size_t len,
                                                     uint8_t *out,
                                                     size_t *out_len);

/*
 Parse a `GET_BROADCAST_SMS_CONFIG` (0x0105) reply into `out`/`out_count`,
 which must have room for SAMSUNG_SIT_MAX_BROADCAST_RANGES entries.

 A CP that has no config yet is not an error: it comes back as
 `out_count == 0`.
 */
SamsungSitStatus samsung_sit_parse_broadcast_sms_config(const uint8_t *data,
                                                        size_t len,
                                                        SamsungSitBroadcastRange *out,
                                                        size_t *out_count);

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
