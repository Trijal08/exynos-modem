// SPDX-License-Identifier: GPL-2.0-or-later
//! Runtime policy is explicit, independent of bus availability or environment.
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    None,
    Polkit,
}

impl Mode {
    pub fn parse(value: &str) -> Result<Self, String> {
        match value {
            "none" => Ok(Self::None),
            "polkit" if cfg!(feature = "polkit") => Ok(Self::Polkit),
            "polkit" => {
                Err("polkit support was not compiled in; build with --features polkit".into())
            }
            _ => Err("authorization mode must be none or polkit".into()),
        }
    }
}

pub fn peer_credentials(sock: &UnixStream) -> io::Result<libc::ucred> {
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of_val(&cred) as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            sock.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    if len as usize != std::mem::size_of_val(&cred) || cred.pid <= 0 {
        return Err(io::Error::other("invalid socket peer credentials"));
    }
    Ok(cred)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn mode_is_explicit_and_never_silently_downgraded() {
        assert_eq!(Mode::parse("none").unwrap(), Mode::None);
        assert!(Mode::parse("auto").is_err());
        assert_eq!(Mode::parse("polkit").is_ok(), cfg!(feature = "polkit"));
    }
    #[test]
    fn credentials_come_from_the_kernel() {
        let (a, _b) = UnixStream::pair().unwrap();
        let cred = peer_credentials(&a).unwrap();
        assert_eq!(cred.pid, std::process::id() as i32);
        assert_eq!(cred.uid, unsafe { libc::geteuid() });
    }
}
