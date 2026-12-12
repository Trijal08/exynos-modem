// SPDX-License-Identifier: GPL-2.0-or-later
//! Prints what resolve() picks, in the same form as the C oracle.
use samsung_carrier_db::{resolve, CarrierIdentity};
fn main() {
    let a: Vec<String> = std::env::args().collect();
    let arg = |n: usize| a.get(n).cloned().unwrap_or_default();
    let id = CarrierIdentity {
        imsi: arg(2),
        iccid: arg(3),
        mccmnc: arg(4),
        spn: arg(5),
        gid1: arg(6),
        gid2: arg(7),
        privilege_access_rule: arg(8),
    };
    match resolve(&a[1], &id) {
        Ok(c) => println!(
            "id {} name {} sha1 {} path {}",
            c.carrier_id,
            c.carrier_name,
            c.manifest_sha1,
            c.manifest_path.display()
        ),
        Err(e) => println!("error {e}"),
    }
}
