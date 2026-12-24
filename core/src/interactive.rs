//! Service requests and terminal parameters for application-owned session channels.
use crate::session::{Error, Result};
use crate::wire::{number, string, Fields};
use std::ffi::{c_char, CStr};

pub(crate) const MAX_DETAIL: usize = 4096;

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub(crate) enum Service {
    Shell = 1,
    Exec = 2,
    Subsystem = 3,
}

impl Service {
    pub(crate) fn name(self) -> &'static [u8] {
        match self {
            Self::Shell => b"shell",
            Self::Exec => b"exec",
            Self::Subsystem => b"subsystem",
        }
    }

    pub(crate) fn from_name(name: &[u8]) -> Option<Self> {
        match name {
            b"shell" => Some(Self::Shell),
            b"exec" => Some(Self::Exec),
            b"subsystem" => Some(Self::Subsystem),
            _ => None,
        }
    }

    pub(crate) fn accepts(self, argument: &[u8]) -> bool {
        match self {
            Self::Shell => argument.is_empty(),
            Self::Exec => (1..=1024).contains(&argument.len()) && !argument.contains(&0),
            Self::Subsystem => valid_name(argument),
        }
    }
}

fn valid_name(name: &[u8]) -> bool {
    (1..=255).contains(&name.len()) && name.iter().all(|c| c.is_ascii_graphic())
}

// RFC 4254 section 8. Unknown high opcodes stop interpretation.
fn terminal_modes(bytes: &[u8]) -> bool {
    if bytes.len() > 1024 {
        return false;
    }
    let mut modes = Fields(bytes);
    while let Ok(opcode) = modes.byte() {
        match opcode {
            0 => return modes.0.is_empty(),
            160..=255 => return true,
            _ if modes.number().is_err() => return false,
            _ => {}
        }
    }
    false
}

fn encode_pty(terminal: &[u8], dimensions: [u32; 4], modes: &[u8]) -> Option<Vec<u8>> {
    // The client ABI documents 1..255 printable bytes for the terminal name.
    if !valid_name(terminal) {
        return None;
    }
    encode_terminal(terminal, dimensions, modes)
}

fn encode_terminal(terminal: &[u8], dimensions: [u32; 4], modes: &[u8]) -> Option<Vec<u8>> {
    // An empty modes string requests the defaults. Encode an empty opcode list as TTY_OP_END.
    let modes = if modes.is_empty() { &[0] } else { modes };
    if !terminal_modes(modes) {
        return None;
    }
    let mut body = Vec::new();
    string(&mut body, terminal);
    for dimension in dimensions {
        number(&mut body, dimension);
    }
    string(&mut body, modes);
    Some(body)
}

pub(crate) fn pty_event(body: &[u8]) -> Result<Option<Vec<u8>>> {
    let mut f = Fields(body);
    let terminal = f.string()?;
    let dimensions = [f.number()?, f.number()?, f.number()?, f.number()?];
    let modes = f.string()?;
    f.end()?;
    // RFC 4254 6.2 carries the client's TERM value. OpenSSH sends an empty
    // string when TERM is unset; accept it like OpenSSH sshd does.
    if !terminal.is_empty() && !valid_name(terminal) {
        return Ok(None);
    }
    Ok(encode_terminal(terminal, dimensions, modes))
}

/// C ABI. Pointers are borrowed only during client_add_session.
#[repr(C)]
pub struct SessionRequest {
    pub size: usize,
    pub service: u32,
    pub argument: *const c_char,
    pub terminal: *const c_char,
    pub columns: u32,
    pub rows: u32,
    pub pixel_width: u32,
    pub pixel_height: u32,
    pub modes: *const u8,
    pub modes_length: usize,
}

pub(crate) struct Request {
    pub service: Service,
    pub argument: Vec<u8>,
    pub pty: Option<Vec<u8>>,
    pub directory_depth: Option<usize>,
}

impl Request {
    pub(crate) fn exec(argument: &[u8]) -> Self {
        Self {
            service: Service::Exec,
            argument: argument.to_vec(),
            pty: None,
            directory_depth: None,
        }
    }

    pub(crate) unsafe fn copy_from(p: *const SessionRequest) -> Result<Self> {
        if p.is_null() || unsafe { p.cast::<usize>().read() } < size_of::<SessionRequest>() {
            return Err(Error::Invalid);
        }
        let r = unsafe { &*p };
        let service = match r.service {
            1 => Service::Shell,
            2 => Service::Exec,
            3 => Service::Subsystem,
            _ => return Err(Error::Invalid),
        };
        let argument = if r.argument.is_null() {
            &[][..]
        } else {
            unsafe { CStr::from_ptr(r.argument) }.to_bytes()
        };
        if !service.accepts(argument) || r.modes_length > 1024 {
            return Err(Error::Invalid);
        }
        let pty = if r.terminal.is_null() {
            if r.modes_length != 0 {
                return Err(Error::Invalid);
            }
            None
        } else {
            let terminal = unsafe { CStr::from_ptr(r.terminal) }.to_bytes();
            let modes = if r.modes_length == 0 {
                &[][..]
            } else if r.modes.is_null() {
                return Err(Error::Invalid);
            } else {
                unsafe { std::slice::from_raw_parts(r.modes, r.modes_length) }
            };
            let dimensions = [r.columns, r.rows, r.pixel_width, r.pixel_height];
            Some(encode_pty(terminal, dimensions, modes).ok_or(Error::Invalid)?)
        };
        Ok(Self {
            service,
            argument: argument.to_vec(),
            pty,
            directory_depth: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::Session;
    use std::ptr;

    #[test]
    fn terminal_modes_require_complete_values_and_honor_unknown_opcodes() {
        assert!(terminal_modes(&[0]));
        assert!(terminal_modes(&[53, 0, 0, 0, 1, 0]));
        assert!(terminal_modes(&[161, 17, 18]));
        assert!(!terminal_modes(&[53, 0, 0]));
        assert!(!terminal_modes(&[53, 0, 0, 0, 1]));
        assert!(!terminal_modes(&[0, 1]));
        assert!(!terminal_modes(&[161; 1025]));
    }

    #[test]
    fn server_pty_event_normalizes_only_empty_modes() {
        let request = |modes: &[u8]| {
            let mut body = Vec::new();
            string(&mut body, b"xterm");
            for value in [80, 24, 640, 480] {
                number(&mut body, value);
            }
            string(&mut body, modes);
            body
        };
        assert_eq!(pty_event(&request(&[])), Ok(Some(request(&[0]))));
        for modes in [&[0][..], &[53, 0, 0, 0, 1, 0], &[161, 17, 18]] {
            let body = request(modes);
            assert_eq!(pty_event(&body), Ok(Some(body)));
        }
        assert_eq!(pty_event(&request(&[53, 0, 0])), Ok(None));
    }

    #[test]
    fn server_pty_event_accepts_an_empty_terminal_name() {
        let request = |terminal: &[u8]| {
            let mut body = Vec::new();
            string(&mut body, terminal);
            for value in [80, 24, 0, 0] {
                number(&mut body, value);
            }
            string(&mut body, &[0]);
            body
        };
        assert_eq!(pty_event(&request(b"")), Ok(Some(request(b""))));
        assert_eq!(pty_event(&request(b"dumb")), Ok(Some(request(b"dumb"))));
        assert_eq!(pty_event(&request(b"x term")), Ok(None));
        assert_eq!(pty_event(&request(&[b'x'; 256])), Ok(None));
        assert_eq!(encode_pty(b"", [80, 24, 0, 0], &[]), None);
    }

    #[test]
    fn server_pty_event_rejects_incomplete_requests() {
        let request = |modes: &[u8]| {
            let mut body = Vec::new();
            string(&mut body, b"xterm");
            for value in [80, 24, 640, 480] {
                number(&mut body, value);
            }
            string(&mut body, modes);
            body
        };
        let mut incomplete = request(&[]);
        incomplete.pop();
        assert_eq!(pty_event(&incomplete), Err(Error::Protocol));
    }

    #[test]
    fn invalid_or_mixed_channel_requests_do_not_replace_valid_configuration() {
        let mut r = SessionRequest {
            size: size_of::<SessionRequest>(),
            service: 1,
            argument: ptr::null(),
            terminal: c"xterm".as_ptr(),
            columns: 80,
            rows: 24,
            pixel_width: 0,
            pixel_height: 0,
            modes: ptr::null(),
            modes_length: 0,
        };
        let mut session = Session::default();
        unsafe {
            session.add_session(&r, 1024).unwrap();
            assert_eq!(session.add_session(&r, 512), Err(Error::Invalid));
            r.service = 3;
            assert_eq!(session.add_session(&r, 1024), Err(Error::Invalid));
            r.argument = c"echo".as_ptr();
            r.modes_length = 1;
            assert_eq!(session.add_session(&r, 1024), Err(Error::Invalid));
            r.modes_length = 0;
            assert_eq!(session.set_sftp(), Err(Error::Invalid));
            for _ in 1..crate::multiplex::MAX_CHANNELS {
                session.add_session(&r, 1024).unwrap();
            }
            assert_eq!(session.add_session(&r, 1024), Err(Error::Invalid));
            r.size = size_of::<usize>();
            assert!(matches!(Request::copy_from(&r), Err(Error::Invalid)));
        }
    }
}
