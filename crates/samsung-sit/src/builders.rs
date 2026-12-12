//! Request builders -- one per SIT request id. Bodies are reverse-engineered
//! from the downstream RIL and pinned against captured frames.

use binrw::{io::Cursor, BinWrite};

use crate::{
    frame_header, msg_id, RadioState, SitError, MAX_APN_LEN, MAX_CREDENTIAL_LEN, MAX_SLOTS,
    SHA1_LEN, SOFTWARE_VERSION_LEN,
};

/// A logical-stack -> physical-slot/port mapping entry for `0x0250`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LogicalSlotMapping {
    pub physical_slot_id: u8,
    pub port_id: u8,
}

/// PDP type of a context: which address families the AP asks the network for.
///
/// The numbering is the RIL's own `GetPdpType()`, which maps the APN's protocol
/// string: `IP` (or empty) to 1, `IPV6` to 2, `IPV4V6` to 3 and `NON-IP` to 5.
/// Only the three IP ones are modelled; the same value reaches the CP in
/// `SETUP_DATA_CALL`, `SET_INITIAL_ATTACH_APN` and `SET_DATA_PROFILE`, and the
/// data-call response comes back with its `addr_type` set to what was granted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum PdpType {
    Ipv4 = 1,
    Ipv6 = 2,
    #[default]
    Ipv4v6 = 3,
}

/// Radio technology in a data request (`@0x0d`), the same numbering the
/// registration responses use.
const RAT_LTE: u8 = 0x0e;
/// Size of each string field in `SET_DEVICE_INFO`, NUL included.
pub const DEVICE_INFO_FIELD: usize = 32;
/// The context id the attach APN occupies. A data call picks its own -- see
/// [`build_setup_data_call`] -- because the second concurrent PDN, which is what
/// IMS is, must not land on top of this one.
const ATTACH_CID: u8 = 1;
/// Android's `ApnTypes` bitmask, describing what a context is for. The bit
/// values are pinned: every one of the 13 distinct masks in the corpus
/// decomposes into these with nothing left over, and each matches the purpose
/// of the APN carrying it.
///
/// | bit | | bit | |
/// |---|---|---|---|
/// | 0x001 | DEFAULT | 0x040 | IMS |
/// | 0x002 | MMS | 0x100 | IA (initial attach) |
/// | 0x004 | SUPL | 0x200 | EMERGENCY |
/// | 0x008 | DUN | 0x800 | XCAP |
/// | 0x010 | HIPRI | | |
///
/// The RIL corroborates three of them directly: `GetProtocolApnType` tests
/// `CanHandleType` against `0x40` for IMS, `0x200` for emergency and `1` for
/// default when it derives the separate SIT apn-type byte at `@0x0f`.
pub mod apn_type {
    pub const DEFAULT: u32 = 0x001;
    pub const MMS: u32 = 0x002;
    pub const SUPL: u32 = 0x004;
    pub const DUN: u32 = 0x008;
    pub const HIPRI: u32 = 0x010;
    pub const FOTA: u32 = 0x020;
    pub const IMS: u32 = 0x040;
    pub const IA: u32 = 0x100;
    pub const EMERGENCY: u32 = 0x200;
    pub const XCAP: u32 = 0x800;
}

/// `@0xf5` selects the request layout: 1 is the 638-byte v2, anything else the
/// 983-byte v3 that carries the traffic descriptor.
const SETUP_DATA_CALL_V3: u8 = 2;
/// The CP's own apn-type byte at `@0x0f`, which the RIL derives separately from
/// the bitmask: 0 for an ordinary context, 1 for IMS, 2 for emergency.
const SIT_APN_TYPE_NORMAL: u8 = 0;
const SIT_APN_TYPE_IMS: u8 = 1;
const SIT_APN_TYPE_EMERGENCY: u8 = 2;
/// `@0xdb` asks the network for P-CSCF addresses: 0 none, 1 v4, 2 v6, 3 both.
/// The vendor sends 0 unless the APN is IMS or emergency capable, which is why
/// an ordinary internet context asks for none.
const PCSCF_REQUEST_NONE: u8 = 0;
const PCSCF_REQUEST_V4: u8 = 1;
const PCSCF_REQUEST_V6: u8 = 2;
const PCSCF_REQUEST_BOTH: u8 = 3;

/// A P-CSCF request names the address families the PDN itself will have, never
/// more. Asking for a family the PDN does not carry is a request the network
/// cannot answer, and this CP does not let it reach the network: a `DNN=ims`
/// context on an IPv6 PDN asking for both families is refused locally with
/// MATCH_ALL_RULE_NOT_ALLOWED (2253) -- the same answer it gives when no URSP
/// rule matched at all, which is what made this look like a policy problem for
/// a month. Captured from this modem's own Android, the IMS context on Telus,
/// whose carrier record makes `ims` IPv6, sends `@0xda = 2` with `@0xdb = 2`;
/// that byte pair is the whole difference between a context the CP forwards
/// and one it refuses.
fn pcscf_for_pdp(pdp: PdpType) -> u8 {
    match pdp {
        PdpType::Ipv4 => PCSCF_REQUEST_V4,
        PdpType::Ipv6 => PCSCF_REQUEST_V6,
        PdpType::Ipv4v6 => PCSCF_REQUEST_BOTH,
    }
}

/// Both the CP's apn-type byte and the P-CSCF request follow from what the
/// context is *for*, so the RIL derives them from the same bitmask rather than
/// taking them separately (`GetProtocolApnType`, `GetPcscfReqType`). Emergency
/// wins over IMS where an APN claims both, matching the RIL's test order.
fn apn_purpose(apn_types: u32, pdp: PdpType) -> (u8, u8) {
    if apn_types & apn_type::EMERGENCY != 0 {
        (SIT_APN_TYPE_EMERGENCY, pcscf_for_pdp(pdp))
    } else if apn_types & apn_type::IMS != 0 {
        (SIT_APN_TYPE_IMS, pcscf_for_pdp(pdp))
    } else {
        (SIT_APN_TYPE_NORMAL, PCSCF_REQUEST_NONE)
    }
}
/// `td_mask` bit for "a DNN follows".
const TD_MASK_DNN: u32 = 2;

fn le32(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

/// Check an APN against the CP's length rules, returning it for a struct field.
/// The attach APN, where empty is meaningful rather than missing: an ATTACH
/// REQUEST that names no APN asks the network to use the subscribed default
/// from the HSS, which is how a UE attaches with nothing configured. Confirmed
/// on hardware -- the CP answers `status=0` and attaches within seconds.
fn check_attach_apn(apn: &str) -> Result<&str, SitError> {
    if apn.len() > MAX_APN_LEN {
        return Err(SitError::ArgTooLong("APN"));
    }
    Ok(apn)
}

fn check_apn(apn: &str) -> Result<&str, SitError> {
    if apn.is_empty() {
        return Err(SitError::ApnRequired);
    }
    if apn.len() > MAX_APN_LEN {
        return Err(SitError::ArgTooLong("APN"));
    }
    Ok(apn)
}

/// Check a credential. Empty is the ordinary case, unlike an APN.
fn check_credential<'a>(value: &'a str, what: &'static str) -> Result<&'a str, SitError> {
    if value.len() > MAX_CREDENTIAL_LEN {
        return Err(SitError::ArgTooLong(what));
    }
    Ok(value)
}

/// Render a checked string into its NUL-padded fixed field.
///
/// The width belongs to the field rather than the value, so it is a const
/// parameter. Callers check the length first; a value that does not fit is a
/// bug in this module, not a runtime condition.
fn fixed<const N: usize>(s: &str) -> [u8; N] {
    let mut buf = [0u8; N];
    buf[..s.len()].copy_from_slice(s.as_bytes());
    buf
}

/// Serialize a request body. Every field is fixed-size and the sink is a
/// `Vec`, so there is nothing here that can fail at runtime.
fn body_of<T: BinWrite + binrw::meta::WriteEndian>(request: &T) -> Vec<u8>
where
    for<'a> <T as BinWrite>::Args<'a>: Default,
{
    let mut cursor = Cursor::new(Vec::new());
    request
        .write(&mut cursor)
        .expect("SIT request body serialization is infallible");
    cursor.into_inner()
}

/// How the network wants an APN's credentials presented.
///
/// The numbering is the CP's own, read out of the RIL's
/// `ConvertAuthTypeToProtocolAuthType`, which is a clamp rather than a table:
/// it passes 1..=3 through and turns everything else -- including Android's
/// "unknown" (-1) -- into 0.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum AuthType {
    #[default]
    None = 0,
    Pap = 1,
    Chap = 2,
    /// Let the network pick between PAP and CHAP.
    PapOrChap = 3,
}

/// The credentials an APN carries.
///
/// Every request that names an APN carries the same triple; only where it sits
/// differs. `SETUP_DATA_CALL` and `SET_INITIAL_ATTACH_APN` put the username at
/// `@0x75`, the password at `@0xa7` and the type at `@0xd9`; `SET_DATA_PROFILE`
/// leads with the type at `@0x77` and follows it with the two strings.
///
/// `TRACE NEEDED`: these offsets come from the RIL decompile alone. Every
/// captured request has empty credentials -- the SIMs traced so far need none --
/// so nothing on the wire confirms them, in particular that the username
/// precedes the password rather than the other way round.
#[derive(Debug, Clone, Copy, Default)]
pub struct ApnAuth<'a> {
    pub auth: AuthType,
    pub user: &'a str,
    pub password: &'a str,
}

/// A bare query request: 4 reserved zero bytes.
pub fn build_query(id: u16, token: u16) -> Vec<u8> {
    frame_header(id, token, &[0u8; 4])
}

/// `GET_BASE_BAND_VERSION` (0x0901), 13 bytes: `u32 rsvd @8`, `u8 selector @12`.
///
/// The selector is not optional. A bare 12-byte query leaves it off and the CP
/// answers a partially filled block whose validity mask varies between
/// identical requests; downstream always sends
/// [`crate::VERSION_ALL_FIELDS`] and always gets a complete one back.
pub fn build_get_base_band_version(token: u16, selector: u8) -> Vec<u8> {
    let mut body = [0u8; 5];
    body[4] = selector;
    frame_header(msg_id::GET_BASE_BAND_VERSION, token, &body)
}

pub fn build_set_radio_power(token: u16, state: RadioState) -> Vec<u8> {
    let mut body = [0u8; 10];
    le32(&mut body, 4, state as u32);
    frame_header(msg_id::SET_RADIO_POWER, token, &body)
}

pub fn build_set_preferred_modem(token: u16, modem_index: u8) -> Vec<u8> {
    let mut body = [0u8; 5];
    body[4] = modem_index;
    frame_header(msg_id::SET_PREFERRED_DATA_MODEM, token, &body)
}

/// `SET_DATA_PROFILE` (0x0613), 238-byte body.
///
/// Offsets in the comments are frame offsets, which is what the RIL decompile
/// and the notes both use; the body starts 8 bytes in, so a field's position
/// here is its frame offset minus 8. Every field the vendor builder writes is
/// named, including the ones we always leave zero -- what the CP is willing to
/// be told is part of the protocol whether or not we use it.
///
/// This request leads its credentials with the auth type, unlike the two below.
#[derive(BinWrite)]
#[bw(little)]
struct SetDataProfileRequest<'a> {
    #[bw(pad_before = 4)]
    profile_id: u32, // @0x0c  0xffffffff = let the CP assign
    #[bw(map = |s: &&str| fixed::<101>(s))]
    apn: &'a str, // @0x10
    pdp_type: u8,         // @0x75
    roaming_pdp_type: u8, // @0x76
    auth: u8,             // @0x77
    #[bw(map = |s: &&str| fixed::<50>(s))]
    user: &'a str, // @0x78
    #[bw(map = |s: &&str| fixed::<50>(s))]
    password: &'a str, // @0xaa
    /// @0xdc, unmapped: the one byte between the password and the connection
    /// limits that nothing in the decompile writes.
    _unmapped: u8,
    /// @0xdd maxConns/maxConnsTime, copied verbatim from the vendor's
    /// RIL_DataProfileInfo. The compiler merged the copy, so the boundaries
    /// inside these eight bytes are not pinned down.
    _max_conns: [u8; 8],
    wait_time: u32,           // @0xe5
    enabled: u8,              // @0xe9
    supported_apn_types: u32, // @0xea
    /// @0xee which radio technologies the profile applies to. The vendor sets
    /// this per APN; leaving it zero has never been refused.
    bearer_bitmask: u32,
    _reserved: u32, // @0xf2  zero in every captured profile
}

/// `pdp` fills both the profile's protocol (`@0x75`) and its roaming protocol
/// (`@0x76`); the corpus always sets the two together.
/// `bearers` is the radio-technology mask for `@0xee`, bit `n` per RIL radio
/// technology `n`. The carrier database stores Android's framework encoding,
/// bit `n-1`, so a database value is shifted left by one: Telus's IMS entry is
/// 681732 there and 1363464 on the wire, Fizz's 663552 and 1327104 -- both
/// exactly what this modem's own Android sends. Zero is accepted by the CP and
/// declares a profile valid on no radio technology at all.
pub fn build_set_data_profile(
    token: u16,
    apn: &str,
    pdp: PdpType,
    apn_types: u32,
    bearers: u32,
    auth: &ApnAuth,
) -> Result<Vec<u8>, SitError> {
    build_set_data_profile_roaming(token, apn, pdp, pdp, apn_types, bearers, auth)
}

/// As above, with the roaming protocol given separately.
///
/// Stock sends the carrier's own roaming protocol here, which is not always the
/// home one. Measured against the capture on identical firmware:
/// `services.telus.com` and `sos` go out with pdp 2 and roaming **3**, where
/// copying the home protocol sent 2. Keeping the copying form above means the
/// callers that genuinely have only one protocol stay unchanged.
#[allow(clippy::too_many_arguments)]
pub fn build_set_data_profile_roaming(
    token: u16,
    apn: &str,
    pdp: PdpType,
    roaming_pdp: PdpType,
    apn_types: u32,
    bearers: u32,
    auth: &ApnAuth,
) -> Result<Vec<u8>, SitError> {
    let request = SetDataProfileRequest {
        profile_id: u32::MAX,
        apn: check_apn(apn)?,
        pdp_type: pdp as u8,
        roaming_pdp_type: roaming_pdp as u8,
        auth: auth.auth as u8,
        user: check_credential(auth.user, "APN username")?,
        password: check_credential(auth.password, "APN password")?,
        _unmapped: 0,
        _max_conns: [0u8; 8],
        wait_time: 0,
        enabled: 1,
        supported_apn_types: apn_types,
        bearer_bitmask: bearers,
        _reserved: 0,
    };
    Ok(frame_header(
        msg_id::SET_DATA_PROFILE,
        token,
        &body_of(&request),
    ))
}

/// `SET_INITIAL_ATTACH_APN` (0x0603), 243-byte body. Shares its whole head --
/// through the credentials, the auth type, the PDP type and the P-CSCF request
/// -- with `SETUP_DATA_CALL` below, and adds a roaming pair at the end. It
/// carries no apn-type bitmask: the attach APN is whatever it is.
#[derive(BinWrite)]
#[bw(little)]
struct SetInitialAttachApnRequest<'a> {
    #[bw(pad_before = 4)]
    cid: u8, // @0x0c  the attach context
    rat: u8,             // @0x0d  0x0e = LTE, 0x16 when the PDP type is NON-IP
    tethered_profile: u8, // @0x0e  the vendor's dataProfileId == 1 test
    sit_apn_type: u8,    // @0x0f  0 normal, 1 IMS, 2 emergency
    #[bw(map = |s: &&str| fixed::<101>(s))]
    apn: &'a str, // @0x10
    #[bw(map = |s: &&str| fixed::<50>(s))]
    user: &'a str, // @0x75
    #[bw(map = |s: &&str| fixed::<50>(s))]
    password: &'a str, // @0xa7
    auth: u8,          // @0xd9
    pdp_type: u8,      // @0xda
    pcscf_request: u8, // @0xdb
    /// @0xdc..@0xf8, unmapped for this request. `SETUP_DATA_CALL` puts the
    /// handover addresses in the same place, but the attach builder is a
    /// separate function and nothing in it writes here.
    _unmapped: [u8; 28],
    roaming_pdp_type: u8,      // @0xf8
    roaming_pcscf_request: u8, // @0xf9
    _reserved: u8,             // @0xfa  last byte of the request
}

/// `pdp` fills both the attach protocol (`@0xda`) and its roaming counterpart
/// (`@0xf8`).
///
/// The attach asks for P-CSCF addresses even though the vendor's does not, and
/// it is the only request that can: on this network the IMS PDN is created by
/// the attach itself when the attach APN names it, so a later
/// `SETUP_DATA_CALL` for the same DNN resolves to a context that already
/// exists and returns the parameters it was created with.  Asking there is too
/// late -- the PCO was sent without a P-CSCF request and the network answers
/// with none, which is silent: an address and an MTU arrive, the proxy slots
/// are zero, and the CP has nowhere to register.
///
/// HW-confirmed on an s5400 against Telus: with the attach request otherwise
/// byte-identical, `PCSCF_REQUEST_NONE` yields a granted PDN whose P-CSCF
/// region is zeroed, and `PCSCF_REQUEST_BOTH` yields
/// `2001:568:fff2:300::e` and `2001:568:fff3:300::e`.
///
/// Asking costs nothing on an attach that is not IMS: the network returns no
/// proxies and the slots stay zero, exactly as they do today.
///
/// It no longer asks at all, which is what this modem's own Android does: its
/// attach carries pcscf 0 on both stacks, captured off /proc/sitdump. Asking
/// was right only while the attach APN was the IMS APN, because then the
/// attach *was* the IMS PDN and its PCO was the only chance of being given
/// proxies. The attach APN is the carrier's own entry now, the network hands
/// out no proxies for it either way -- its granted context carries DNS and no
/// P-CSCF -- and a non-IMS attach asking for IMS proxies is a request Android
/// never makes.
pub fn build_set_initial_attach_apn(
    token: u16,
    apn: &str,
    pdp: PdpType,
    auth: &ApnAuth,
) -> Result<Vec<u8>, SitError> {
    build_set_initial_attach_apn_for_stack(token, 0, apn, pdp, PCSCF_REQUEST_NONE, auth)
}

/// Each logical stack owns fifteen contexts: attach uses CID 1 or 16.
/// `pcscf` is what the attach asks the network for at `@0xdb`, for both the
/// home and the roaming field. Stock asks for nothing: its CP grants the IMS
/// PDN on request and the addresses arrive with that PDN, in the
/// SETUP_DATA_CALL response. Ask for them here only where the attach is what
/// creates the IMS context, because a later SETUP_DATA_CALL for the same DNN
/// returns the parameters the context was created with -- too late to start
/// asking, and the network then grants no addresses at all.
pub fn build_set_initial_attach_apn_for_stack(
    token: u16,
    stack: u8,
    apn: &str,
    pdp: PdpType,
    pcscf: u8,
    auth: &ApnAuth,
) -> Result<Vec<u8>, SitError> {
    build_set_initial_attach_apn_roaming(token, stack, apn, pdp, PdpType::Ipv4, pcscf, auth)
}

/// As above, with the carrier's roaming protocol given separately for `@0xf8`.
///
/// The form above hard-codes IPv4 there and says Android does the same whatever
/// the home protocol is. That reading was wrong, and the reason it looked right
/// is a bug that has since been fixed elsewhere. What stock actually sends,
/// read off `@0xf8` of the attach in three captures:
///
/// ```text
/// tokay  AT&T   enhancedphone   pdp 3   roaming 3
/// komodo Telus  sp.telus.com    pdp 3   roaming 1
/// komodo Fizz   mobile.bm       pdp 1   roaming 1
/// ```
///
/// which is the carrier record's own roaming column in all three. The old note
/// here claimed Telus's record says 3, so Android could not be reading it --
/// but that 3 came from the ims.db generator, which used to substitute the home
/// protocol when CarrierSettings omitted `roaming_protocol`. proto2 omits a
/// field equal to its default and that default is IP, so Telus's genuine
/// `roaming_protocol="IP"` decoded as absent and became 3. The factory
/// protobufs settle it: `att5g_us` states `enhancedphone` protocol 2 roaming 2
/// (SIT 3/3), `telus_ca` states `sp.telus.com` protocol 2 with roaming absent
/// (SIT 3/1), `fizz_ca` states `mobile.bm` with both absent (SIT 1/1). Each
/// matches the wire exactly.
///
/// It is not cosmetic on a SIM whose serving PLMN is not its home one -- tokay
/// is a 310280 card served by 310410 -- because that is when the CP uses this
/// field. An AT&T attach context asked for as IPv4 is not the IPv4v6 the
/// carrier declares.
#[allow(clippy::too_many_arguments)]
pub fn build_set_initial_attach_apn_roaming(
    token: u16,
    stack: u8,
    apn: &str,
    pdp: PdpType,
    roaming_pdp: PdpType,
    pcscf: u8,
    auth: &ApnAuth,
) -> Result<Vec<u8>, SitError> {
    if stack > 1 {
        return Err(SitError::ArgOutOfRange("logical stack"));
    }
    let request = SetInitialAttachApnRequest {
        cid: ATTACH_CID + 15 * stack,
        rat: RAT_LTE,
        tethered_profile: 0,
        sit_apn_type: SIT_APN_TYPE_NORMAL,
        apn: check_attach_apn(apn)?,
        user: check_credential(auth.user, "APN username")?,
        password: check_credential(auth.password, "APN password")?,
        auth: auth.auth as u8,
        pdp_type: pdp as u8,
        pcscf_request: pcscf,
        _unmapped: [0u8; 28],
        /* The carrier's own roaming protocol; see the doc comment. */
        roaming_pdp_type: roaming_pdp as u8,
        roaming_pcscf_request: pcscf,
        _reserved: 0,
    };
    Ok(frame_header(
        msg_id::SET_INITIAL_ATTACH_APN,
        token,
        &body_of(&request),
    ))
}

/// `SETUP_DATA_CALL` (0x0600), 975-byte body -- the v3 layout, selected by
/// `version`. The v2 one stops at `@0x27e`, which is where the traffic
/// descriptor's extension begins.
///
/// `pdp_type` is what we ask the network for; the CP answers with the family it
/// actually granted, which can be narrower (an IPv4v6 request on an IPv4-only
/// APN comes back `addr_type = 1`).
#[derive(BinWrite)]
#[bw(little)]
struct SetupDataCallRequest<'a> {
    #[bw(pad_before = 4)]
    cid: u8, // @0x0c  host-chosen, echoed back in the response
    rat: u8,              // @0x0d
    tethered_profile: u8, // @0x0e
    sit_apn_type: u8,     // @0x0f
    #[bw(map = |s: &&str| fixed::<101>(s))]
    apn: &'a str, // @0x10
    #[bw(map = |s: &&str| fixed::<50>(s))]
    user: &'a str, // @0x75
    #[bw(map = |s: &&str| fixed::<50>(s))]
    password: &'a str, // @0xa7
    auth: u8,          // @0xd9
    pdp_type: u8,      // @0xda
    pcscf_request: u8, // @0xdb
    /// @0xdc/@0xe0, written only on an IWLAN handover, when the reason is
    /// HANDOVER and the address comes out of the RIL's `addresses` string.
    handover_ipv4: [u8; 4],
    handover_ipv6: [u8; 16],
    _unmapped: u8,  // @0xf0  the vendor writes an explicit zero here
    apn_types: u32, // @0xf1
    version: u8,    // @0xf5
    /// The slice descriptor. `sd` and `mapped_sd` are -1 for "no slice", which
    /// is what every captured request sends -- this network has no URSP rules
    /// for us and the CP falls back on the catch-all below.
    pdu_session_id: u32, // @0xf6
    slice_valid: u8, // @0xfa
    sst: u8,         // @0xfb
    sd: u32,         // @0xfc
    mapped_sst: u8,  // @0x100
    mapped_sd: u32,  // @0x101
    /// Zero here forbids the catch-all URSP rule, and with no attach APN there
    /// is nothing else to match, so the CP answers MATCH_ALL_RULE_NOT_ALLOWED
    /// (2253) with no address. Every captured request sends 1.
    match_all_rule_allowed: u8, // @0x105
    td_mask: u32, // @0x106
    #[bw(map = |s: &&str| fixed::<101>(s))]
    dnn: &'a str, // @0x10a
    os_app_id: [u8; 255],  // @0x16f
    td_tail: [u8; 16],     // @0x26e
    /// The v3 extension: a traffic descriptor's IP 3-tuple, then the same
    /// again in a packed record at @0x3b5. Never non-zero in the corpus.
    td_ipv4: [u8; 4], // @0x27e
    td_ipv4_alt: [u8; 4],  // @0x282
    td_ipv6: [u8; 16],     // @0x286
    td_ipv6_prefix_len: u8, // @0x296
    td_protocol_id: u8,    // @0x297
    td_remote_port: u16,   // @0x298
    td_port_range_start: u16, // @0x29a
    td_port_range_end: u16, // @0x29c
    _unmapped_tail: [u8; 23], // @0x29e  nothing in the decompile writes it
    connection_capabilities: u8, // @0x2b5
    #[bw(map = |s: &&str| fixed::<255>(s))]
    fqdn: &'a str, // @0x2b6
    ip3tuple: [u8; 33], // @0x3b5
    always_on_pdu: u8,  // @0x3d6  last byte of the request
}

/// Activate a PDP context. `cid` is the caller's to pick and the CP echoes it
/// back at item+`0x02`: it is how a second concurrent context -- IMS alongside
/// the default APN -- stays distinct from the attach context on
/// [`ATTACH_CID`]. What the context is *for* comes from `apn_types`, which
/// decides both the CP's apn-type byte and whether we ask the network for
/// P-CSCF addresses.
pub fn build_setup_data_call(
    token: u16,
    cid: u8,
    apn: &str,
    pdp: PdpType,
    apn_types: u32,
    auth: &ApnAuth,
) -> Result<Vec<u8>, SitError> {
    let apn = check_apn(apn)?;
    let (sit_apn_type, pcscf_request) = apn_purpose(apn_types, pdp);
    let request = SetupDataCallRequest {
        cid,
        rat: RAT_LTE,
        tethered_profile: 0,
        sit_apn_type,
        apn,
        user: check_credential(auth.user, "APN username")?,
        password: check_credential(auth.password, "APN password")?,
        auth: auth.auth as u8,
        pdp_type: pdp as u8,
        pcscf_request,
        handover_ipv4: [0u8; 4],
        handover_ipv6: [0u8; 16],
        _unmapped: 0,
        apn_types,
        version: SETUP_DATA_CALL_V3,
        pdu_session_id: 0,
        slice_valid: 0,
        sst: 0,
        sd: u32::MAX,
        mapped_sst: 0,
        mapped_sd: u32::MAX,
        match_all_rule_allowed: 1,
        td_mask: TD_MASK_DNN,
        dnn: apn,
        os_app_id: [0u8; 255],
        td_tail: [0u8; 16],
        td_ipv4: [0u8; 4],
        td_ipv4_alt: [0u8; 4],
        td_ipv6: [0u8; 16],
        td_ipv6_prefix_len: 0,
        td_protocol_id: 0,
        td_remote_port: 0,
        td_port_range_start: 0,
        td_port_range_end: 0,
        _unmapped_tail: [0u8; 23],
        connection_capabilities: 0,
        fqdn: "",
        ip3tuple: [0u8; 33],
        always_on_pdu: 0,
    };
    Ok(frame_header(
        msg_id::SETUP_DATA_CALL,
        token,
        &body_of(&request),
    ))
}

/// Why a data call is being torn down, in the CP's own numbering (`@0x0d`).
///
/// Downstream sends [`Normal`](DeactReason::Normal) for an ordinary teardown.
/// [`PdpReset`](DeactReason::PdpReset) is named in the RIL binary --
/// `PsService::tryDeactPdpOnAbnormalState` logs `"IPv4 is 0000,
/// DEACT_REASON_PDP_RESET"` before passing 2 -- and is what it reaches for when
/// a context is up but broken. That distinction is load-bearing: a context the
/// CP declines to drop for `Normal` (status 2, `GENERIC_FAILURE`) does go down
/// for `PdpReset`, which is the only way to make it renegotiate its address
/// families. HW-confirmed 2026-07-31.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum DeactReason {
    #[default]
    Normal = 0,
    PdpReset = 2,
}

pub fn build_deactivate_data_call(token: u16, cid: u8, reason: DeactReason) -> Vec<u8> {
    let mut body = [0u8; 6];
    body[4] = cid;
    body[5] = reason as u8;
    frame_header(msg_id::DEACTIVATE_DATA_CALL, token, &body)
}

pub fn build_get_data_call_list(token: u16) -> Vec<u8> {
    build_query(msg_id::GET_DATA_CALL_LIST, token)
}

pub fn build_set_fast_dormancy_info(token: u16) -> Vec<u8> {
    frame_header(
        msg_id::SET_FAST_DORMANCY_INFO,
        token,
        &[0, 0, 0, 0, 0x0a, 0x0a, 0x0a, 0x0a],
    )
}

pub fn build_set_indication_filter(token: u16, filter: u32) -> Vec<u8> {
    let mut body = [0u8; 8];
    le32(&mut body, 4, filter);
    frame_header(msg_id::SET_INDICATION_FILTER, token, &body)
}

pub fn build_set_screen_state(token: u16, screen_on: bool) -> Vec<u8> {
    let mut body = [0u8; 8];
    le32(&mut body, 4, screen_on as u32);
    frame_header(msg_id::SET_SCREEN_STATE, token, &body)
}

/// AP system time. `year` is the full year (1900..=2155) and `month` is 1-12;
/// the rest are the usual calendar/clock values. The CP wants *local* time, not
/// UTC -- that is what downstream sends.
///
/// Both the year and the month are rebased on the wire: the year against 1900
/// and the month against zero (`tm`'s convention). A captured downstream frame
/// taken on 2026-07-13 carries `7e 06 0d` for year/month/day, so July is 6.
pub fn build_set_ap_system_time(
    token: u16,
    year: u16,
    month: u8,
    day: u8,
    hour: u8,
    minute: u8,
    second: u8,
) -> Result<Vec<u8>, SitError> {
    if !(1900..=1900 + 0xff).contains(&year) {
        return Err(SitError::ArgOutOfRange("AP system time year"));
    }
    if !(1..=12).contains(&month) {
        return Err(SitError::ArgOutOfRange("AP system time month"));
    }
    let mut body = [0u8; 10];
    body[4] = (year - 1900) as u8;
    body[5] = month - 1;
    body[6] = day;
    body[7] = hour;
    body[8] = minute;
    body[9] = second;
    Ok(frame_header(msg_id::SET_AP_SYSTEM_TIME, token, &body))
}

/// `OEM_CONFIG` (0x4605), which the RIL log names `SET_SW_VERSION_NUMBER`: the
/// CP firmware's two-digit software version as ASCII at `@12`, a 14-byte frame.
///
/// It tracks the firmware across the corpus -- `"33"` on the build this device
/// runs, `"34"` on a newer one -- and the digits are exactly the two
/// `GET_IMEISV` (0x0402) appends to the IMEI. Read them there rather than
/// baking in the value one CP build happened to have; see
/// [`crate::parse_software_version`].
pub fn build_oem_config(token: u16, software_version: &str) -> Result<Vec<u8>, SitError> {
    let digits = software_version.as_bytes();
    if digits.len() != SOFTWARE_VERSION_LEN || !digits.iter().all(u8::is_ascii_digit) {
        return Err(SitError::ArgOutOfRange("software version"));
    }
    let mut body = [0u8; 4 + SOFTWARE_VERSION_LEN];
    body[4..].copy_from_slice(digits);
    Ok(frame_header(msg_id::OEM_CONFIG, token, &body))
}

pub fn build_set_modem_config(token: u16) -> Vec<u8> {
    frame_header(msg_id::SET_MODEM_CONFIG, token, &[0u8; 5])
}

/// SET_MODEM_CONFIG encodes one/two live logical modems as 0/1, respectively.
/// The July 14 Android DSDS capture sends 1 through stack 0.
pub fn build_set_modem_config_count(token: u16, count: u8) -> Result<Vec<u8>, SitError> {
    if !(1..=2).contains(&count) {
        return Err(SitError::ArgOutOfRange("live modem count"));
    }
    Ok(frame_header(msg_id::SET_MODEM_CONFIG, token, &[0, 0, 0, 0, count - 1]))
}

/// `SET_DEVICE_INFO` (0x0922): what the *AP* is, told to the CP.
///
/// **Four** 32-byte NUL-padded fields: the model at body+4, the OS build at
/// body+36, the board codename at body+68 and a vendor software-version string
/// at body+100. The body was always 132 bytes, so the fourth field was already
/// allocated and simply left zero.
///
/// Measured against Android on baseband g5400c-260604-260807-B-16035863, both
/// stacks: `Pixel 9 Pro XL` / `CP2A.260605.016` / `komodo` / `17`. The build
/// varies between captures, so the CP takes it as free text.
///
/// Each is capped at 31 characters plus a NUL. An earlier version allowed 95
/// for the build, which would have written straight through the codename field.
pub fn build_device_info(
    token: u16,
    model: &str,
    build: &str,
    codename: &str,
    sw_version: &str,
) -> Result<Vec<u8>, SitError> {
    let mut body = vec![0u8; 132];
    for (off, value, what) in [
        (4usize, model, "device model"),
        (36, build, "device build"),
        (68, codename, "device codename"),
        (100, sw_version, "device sw version"),
    ] {
        if value.len() > DEVICE_INFO_FIELD - 1 {
            return Err(SitError::ArgTooLong(what));
        }
        body[off..off + value.len()].copy_from_slice(value.as_bytes());
    }
    Ok(frame_header(msg_id::DEVICE_INFO, token, &body))
}

pub fn build_carrier_manifest(
    token: u16,
    directory: &str,
    sha1: &[u8; SHA1_LEN],
) -> Result<Vec<u8>, SitError> {
    let dir = directory.as_bytes();
    if dir.is_empty() || dir.len() > 255 {
        return Err(SitError::ArgOutOfRange("carrier-config directory length"));
    }
    let mut body = vec![0u8; 524];
    le32(&mut body, 4, dir.len() as u32);
    body[8..8 + dir.len()].copy_from_slice(dir);
    le32(&mut body, 264, SHA1_LEN as u32);
    body[268..268 + SHA1_LEN].copy_from_slice(sha1);
    Ok(frame_header(msg_id::CARRIER_CONFIG_MANIFEST, token, &body))
}

pub fn build_set_logical_slot_mapping(
    token: u16,
    mappings: &[LogicalSlotMapping],
) -> Result<Vec<u8>, SitError> {
    if mappings.is_empty() || mappings.len() > MAX_SLOTS {
        return Err(SitError::ArgOutOfRange("slot mapping count"));
    }
    let mut body = [0u8; 13];
    body[4] = mappings.len() as u8;
    for (i, m) in mappings.iter().enumerate() {
        body[5 + 2 * i] = m.physical_slot_id;
        body[6 + 2 * i] = m.port_id;
    }
    Ok(frame_header(msg_id::SET_LOGICAL_SLOT_MAPPING, token, &body))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dsds_attach_and_modem_count() {
        let auth = ApnAuth::default();
        let first = build_set_initial_attach_apn_for_stack(1, 0, "wbdata", PdpType::Ipv4v6, PCSCF_REQUEST_NONE, &auth).unwrap();
        let second = build_set_initial_attach_apn_for_stack(1, 1, "wbdata", PdpType::Ipv4v6, PCSCF_REQUEST_NONE, &auth).unwrap();
        assert_eq!(second[12], 16);
        assert_eq!(&first[13..], &second[13..]);
        assert_eq!(second[218], 3);
        // @0xf8 roaming protocol: IPv4 regardless of the home protocol.
        assert_eq!(second[248], PdpType::Ipv4 as u8);
        assert!(build_set_initial_attach_apn_for_stack(1, 2, "wbdata", PdpType::Ipv4v6, PCSCF_REQUEST_NONE, &auth).is_err());
        assert_eq!(build_set_modem_config_count(1, 1).unwrap(), build_set_modem_config(1));
        assert_eq!(build_set_modem_config_count(1, 2).unwrap()[12], 1);
        assert!(build_set_modem_config_count(1, 0).is_err());
        assert!(build_set_modem_config_count(1, 3).is_err());
    }

    #[test]
    fn data_requests() {
        let profile = build_set_data_profile(1, "internet", PdpType::Ipv4, apn_type::DEFAULT, 0, &ApnAuth::default()).unwrap();
        assert_eq!(profile.len(), 246);
        assert_eq!(&profile[16..24], b"internet");
        assert_eq!(profile[12], 0xff);
        assert_eq!(profile[0x75], 1);
        assert_eq!(profile[0xe9], 1);

        // Empty is legal here and nowhere else: it asks the network for the
        // subscribed default. HW-confirmed -- status=0, attached in seconds.
        let empty = build_set_initial_attach_apn(1, "", PdpType::Ipv4v6, &ApnAuth::default()).unwrap();
        assert_eq!(empty.len(), 251);
        assert_eq!(&empty[16..117], &[0u8; 101]);
        assert!(build_setup_data_call(3, 2, "", PdpType::Ipv4, apn_type::DEFAULT, &ApnAuth::default()).is_err());

        let attach = build_set_initial_attach_apn(2, "internet", PdpType::Ipv4, &ApnAuth::default()).unwrap();
        assert_eq!(attach.len(), 251);
        assert_eq!(&attach[16..24], b"internet");
        assert_eq!(attach[0xda], 1);
        assert_eq!(attach[0xf8], 1);

        let setup = build_setup_data_call(3, 2, "internet", PdpType::Ipv4, apn_type::DEFAULT, &ApnAuth::default()).unwrap();
        assert_eq!(setup.len(), 983);
        // @0xf1 is a u32, not two bytes, and it is the caller's to choose:
        // it describes the APN, so only whoever knows what the context is for
        // can fill it in.
        assert_eq!(
            u32::from_le_bytes(setup[0xf1..0xf5].try_into().unwrap()),
            apn_type::DEFAULT
        );
        assert_eq!(setup[0xfc], 0xff);
        assert_eq!(setup[0x101], 0xff);
        // The traffic descriptor: without these the CP answers 2253.
        assert_eq!(setup[0x105], 1);
        assert_eq!(u32::from_le_bytes(setup[0x106..0x10a].try_into().unwrap()), 2);
        assert_eq!(&setup[0x10a..0x112], b"internet");

        // @0xf8 is the carrier's roaming protocol, not a copy of the home one
        // and not a constant. The three values stock was measured sending.
        for (apn, pdp, roaming) in [
            ("enhancedphone", PdpType::Ipv4v6, PdpType::Ipv4v6), // AT&T, tokay
            ("sp.telus.com", PdpType::Ipv4v6, PdpType::Ipv4),    // Telus, komodo
            ("mobile.bm", PdpType::Ipv4, PdpType::Ipv4),         // Fizz, komodo
        ] {
            let f = build_set_initial_attach_apn_roaming(
                7,
                0,
                apn,
                pdp,
                roaming,
                PCSCF_REQUEST_NONE,
                &ApnAuth::default(),
            )
            .unwrap();
            assert_eq!(f.len(), 251);
            assert_eq!(f[0xda], pdp as u8);
            assert_eq!(f[0xf8], roaming as u8);
        }
        // The older entry point keeps the IPv4 it always sent.
        let legacy = build_set_initial_attach_apn_for_stack(
            8,
            0,
            "enhancedphone",
            PdpType::Ipv4v6,
            PCSCF_REQUEST_NONE,
            &ApnAuth::default(),
        )
        .unwrap();
        assert_eq!(legacy[0xf8], PdpType::Ipv4 as u8);

        let deact = build_deactivate_data_call(4, 1, DeactReason::Normal);
        assert_eq!(deact.len(), 14);
        assert_eq!(deact[12], 1);

        assert_eq!(build_get_data_call_list(5).len(), 12);

        let fd = build_set_fast_dormancy_info(6);
        assert_eq!(fd.len(), 16);
        assert_eq!(&fd[12..16], &[0x0a, 0x0a, 0x0a, 0x0a]);
    }

    #[test]
    fn config_requests() {
        let info = build_device_info(2, "Pixel 9a", "TEST.BUILD", "tegu", "17").unwrap();
        assert_eq!(info.len(), 140);
        assert_eq!(&info[12..20], b"Pixel 9a");
        assert_eq!(&info[44..54], b"TEST.BUILD");
        assert_eq!(&info[76..80], b"tegu");
        // Field 4 (body+100 == frame+108): the vendor software version. The
        // body was always 132 bytes, so this field existed and was left zero.
        assert_eq!(&info[108..110], b"17");
        // Each field is 31 characters plus a NUL; a longer one used to run
        // straight through the field after it.
        assert!(build_device_info(2, "m", &"x".repeat(32), "c", "").is_err());

        let sha1: [u8; 20] = std::array::from_fn(|i| i as u8);
        let manifest = build_carrier_manifest(3, "/vendor/firmware/carrierconfig", &sha1).unwrap();
        assert_eq!(manifest.len(), 532);
        assert_eq!(manifest[12], 30);
        assert_eq!(manifest[0x110], 20);
        assert_eq!(&manifest[0x114..0x128], &sha1);

        let screen = build_set_screen_state(4, false);
        assert_eq!(screen.len(), 16);
        assert_eq!(screen[2], 0x02);
        assert_eq!(screen[3], 0x09);
        assert_eq!(&screen[12..16], &[0, 0, 0, 0]);
    }

    #[test]
    fn boot_config_requests() {
        // July, which the CP numbers 6.
        let time = build_set_ap_system_time(0x42, 2026, 7, 8, 15, 38, 12).unwrap();
        assert_eq!(
            time,
            &[
                0x00, 0x00, 0x49, 0x09, 0x12, 0x00, 0x42, 0x00, 0x00, 0x00, 0x00, 0x00, 0x7e, 0x06,
                0x08, 0x0f, 0x26, 0x0c
            ]
        );
        assert!(build_set_ap_system_time(0x42, 2026, 0, 8, 15, 38, 12).is_err());
        assert!(build_set_ap_system_time(0x42, 2026, 13, 8, 15, 38, 12).is_err());
        // Byte-for-byte the captured downstream frame, once the token matches.
        assert_eq!(
            build_oem_config(0x43, "33").unwrap(),
            &[0x00, 0x00, 0x05, 0x46, 0x0e, 0x00, 0x43, 0x00, 0x00, 0x00, 0x00, 0x00, 0x33, 0x33]
        );
        assert_eq!(build_oem_config(0x43, "34").unwrap()[12..], [0x33, 0x34]);
        for bad in ["", "3", "333", "3a"] {
            assert!(build_oem_config(0x43, bad).is_err());
        }
        assert_eq!(
            build_set_modem_config(0x44),
            &[0x00, 0x00, 0x3f, 0x09, 0x0d, 0x00, 0x44, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]
        );
    }

    #[test]
    fn radio_and_slot_mapping() {
        let power = build_set_radio_power(9, RadioState::On);
        assert_eq!(power.len(), 18);
        assert_eq!(power[12], 2); // On

        let map = build_set_logical_slot_mapping(
            0xa,
            &[LogicalSlotMapping {
                physical_slot_id: 1,
                port_id: 0,
            }],
        )
        .unwrap();
        assert_eq!(map.len(), 21);
        assert_eq!(map[12], 1); // count
        assert_eq!(map[13], 1); // physical slot
        assert_eq!(map[14], 0); // port

        assert_eq!(build_set_preferred_modem(1, 0)[12], 0);
        assert!(matches!(
            build_set_data_profile(1, "", PdpType::Ipv4v6, apn_type::DEFAULT, 0, &ApnAuth::default()),
            Err(SitError::ApnRequired)
        ));
    }

    /// Credentials reach all three data requests. `SET_DATA_PROFILE` leads with
    /// the auth type and follows it with the strings; the other two put the
    /// strings first and the type after. Offsets are from the RIL decompile
    /// only -- no captured frame carries credentials -- so pin them here.
    #[test]
    fn credentials_land_at_the_offsets_each_request_uses() {
        let auth = ApnAuth {
            auth: AuthType::Chap,
            user: "alice",
            password: "s3cret",
        };

        let profile = build_set_data_profile(1, "internet", PdpType::Ipv4v6, apn_type::DEFAULT, 0, &auth).unwrap();
        assert_eq!(profile[0x77], 2);
        assert_eq!(&profile[0x78..0x7d], b"alice");
        assert_eq!(&profile[0xaa..0xb0], b"s3cret");

        for frame in [
            build_set_initial_attach_apn(2, "internet", PdpType::Ipv4v6, &auth).unwrap(),
            build_setup_data_call(3, 2, "internet", PdpType::Ipv4v6, apn_type::DEFAULT, &auth).unwrap(),
        ] {
            assert_eq!(&frame[0x75..0x7a], b"alice");
            assert_eq!(&frame[0xa7..0xad], b"s3cret");
            assert_eq!(frame[0xd9], 2);
            // The APN field stops short of the username rather than running
            // over it, and the type byte stops short of the PDP type.
            assert_eq!(&frame[0x10..0x18], b"internet");
            assert_eq!(frame[0x74], 0);
            assert_eq!(frame[0xda], 3);
        }
    }

    /// No credentials is the ordinary case, and must leave the fields zeroed
    /// rather than erroring the way an empty APN does.
    #[test]
    fn absent_credentials_are_not_an_error() {
        let frame = build_setup_data_call(1, 2, "internet", PdpType::Ipv4v6, apn_type::DEFAULT, &ApnAuth::default()).unwrap();
        assert_eq!(frame[0xd9], 0);
        assert!(frame[0x75..0xd9].iter().all(|&b| b == 0));

        let too_long = "x".repeat(MAX_CREDENTIAL_LEN + 1);
        assert!(matches!(
            build_setup_data_call(
                1,
                2,
                "internet",
                PdpType::Ipv4v6,
                apn_type::DEFAULT,
                &ApnAuth { auth: AuthType::Pap, user: &too_long, password: "" },
            ),
            Err(SitError::ArgTooLong("APN username"))
        ));
    }

    /// An IMS context differs from an ordinary one in three bytes, and two of
    /// them follow from the apn-type mask rather than being asked for. Pinned
    /// against the captured `ims` request, which carries cid 3 next to the
    /// `internet` context's 2.
    #[test]
    fn an_ims_context_asks_for_proxies_and_its_own_cid() {
        let ims = build_setup_data_call(1, 3, "ims", PdpType::Ipv4v6, apn_type::IMS, &ApnAuth::default()).unwrap();
        assert_eq!(ims[0x0c], 3); // cid, the caller's to pick
        assert_eq!(ims[0xda], 3);
        assert_eq!(ims[0x0f], SIT_APN_TYPE_IMS);
        assert_eq!(ims[0xdb], PCSCF_REQUEST_BOTH);
        assert_eq!(u32::from_le_bytes(ims[0xf1..0xf5].try_into().unwrap()), apn_type::IMS);

        let internet = build_setup_data_call(1, 2, "internet", PdpType::Ipv4v6, apn_type::DEFAULT, &ApnAuth::default()).unwrap();
        assert_eq!(internet[0x0c], 2);
        assert_eq!(internet[0x0f], SIT_APN_TYPE_NORMAL);
        assert_eq!(internet[0xdb], PCSCF_REQUEST_NONE);

        // An emergency APN outranks IMS where one claims both.
        let sos = build_setup_data_call(1, 4, "sos", PdpType::Ipv4v6, apn_type::IMS | apn_type::EMERGENCY, &ApnAuth::default()).unwrap();
        assert_eq!(sos[0x0f], SIT_APN_TYPE_EMERGENCY);
        assert_eq!(sos[0xdb], PCSCF_REQUEST_BOTH);
    }

    /// A P-CSCF request never names a family the PDN will not have. Pinned
    /// against the captured `ims` context on a carrier whose record makes the
    /// APN IPv6: `@0xda = 2` and `@0xdb = 2` together. Asking for both there is
    /// refused by the CP with MATCH_ALL_RULE_NOT_ALLOWED.
    #[test]
    fn the_pcscf_request_follows_the_pdp_type() {
        for (pdp, want) in [
            (PdpType::Ipv6, PCSCF_REQUEST_V6),
            (PdpType::Ipv4, PCSCF_REQUEST_V4),
            (PdpType::Ipv4v6, PCSCF_REQUEST_BOTH),
        ] {
            let ims = build_setup_data_call(1, 2, "ims", pdp, apn_type::IMS, &ApnAuth::default()).unwrap();
            assert_eq!(ims[0xda], pdp as u8);
            assert_eq!(ims[0xdb], want);

            // The attach asks for no proxies at all, whatever its families,
            // which is what Android's attach carries on both stacks.
            let attach = build_set_initial_attach_apn(1, "internet", pdp, &ApnAuth::default()).unwrap();
            assert_eq!(attach[0xda], pdp as u8);
            assert_eq!(attach[0xdb], PCSCF_REQUEST_NONE);
            assert_eq!(attach[0xf8], PdpType::Ipv4 as u8, "roaming is IPv4");
            assert_eq!(attach[0xf9], PCSCF_REQUEST_NONE);
        }

        // An ordinary context asks for no proxies whatever its families are.
        for pdp in [PdpType::Ipv4, PdpType::Ipv6, PdpType::Ipv4v6] {
            let internet = build_setup_data_call(1, 2, "internet", pdp, apn_type::DEFAULT, &ApnAuth::default()).unwrap();
            assert_eq!(internet[0xdb], PCSCF_REQUEST_NONE);
        }
    }

    /// The PDP type reaches all three data requests, at the offset each uses.
    /// Values are the RIL's own: 1 = IP, 2 = IPV6, 3 = IPV4V6.
    #[test]
    fn pdp_type_selects_the_address_families() {
        for (pdp, want) in [(PdpType::Ipv4, 1), (PdpType::Ipv6, 2), (PdpType::Ipv4v6, 3)] {
            let profile = build_set_data_profile(1, "internet", pdp, apn_type::DEFAULT, 0, &ApnAuth::default()).unwrap();
            assert_eq!((profile[0x75], profile[0x76]), (want, want));

            // The home protocol follows pdp; the roaming one is always IPv4,
            // as Android sends on both stacks.
            let attach = build_set_initial_attach_apn(2, "internet", pdp, &ApnAuth::default()).unwrap();
            assert_eq!((attach[0xda], attach[0xf8]), (want, PdpType::Ipv4 as u8));

            let setup = build_setup_data_call(3, 2, "internet", pdp, apn_type::DEFAULT, &ApnAuth::default()).unwrap();
            assert_eq!(setup[0xda], want);
        }
    }
}
