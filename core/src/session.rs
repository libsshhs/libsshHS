use crate::certificate::{HostAuthority, UserAuthority, PERMIT_PTY, PORT_FORWARDING};
use crate::interactive::{Request as ChannelRequest, SessionRequest};
use crate::profile::{Info, Policy};
use crate::security_key::{SecurityKey, SIGNATURE_LEN};
use std::cell::{Cell, RefCell};
use std::ffi::{c_char, CStr};
use std::future::{poll_fn, Future};
use std::pin::Pin;
use std::rc::Rc;
use std::task::{Context, Poll, Waker};

pub type Result<T> = std::result::Result<T, Error>;

#[repr(i32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Invalid = -1,
    Protocol = -2,
    Crypto = -3,
    Algorithms = -4,
    UnknownHost = -5,
    ChangedHost = -6,
    Auth = -7,
    Service = -8,
    Closed = -9,
    Timeout = -10,
    Cancelled = -11,
    KeyFormat = -12,
    KeyUnlock = -13,
    KeyLimit = -14,
    Certificate = -15,
    SignerRefused = -16,
}
impl From<openssl::error::ErrorStack> for Error {
    fn from(_: openssl::error::ErrorStack) -> Self {
        Error::Crypto
    }
}

#[derive(Clone, Copy)]
#[repr(C)]
pub struct Config {
    pub size: usize,
    pub user: *const c_char,
    pub command: *const c_char,
    pub host_key: [u8; 32],
    pub user_key: [u8; 32],
    pub host_known: u32,
}
impl Config {
    /// Bytes of the first ABI 1 layout, including its trailing alignment.
    pub const V1_SIZE: usize = (3 * std::mem::size_of::<usize>() + 32 + 32 + 4)
        .next_multiple_of(std::mem::align_of::<usize>());
}
impl Default for Config {
    fn default() -> Self {
        Self {
            size: 0,
            user: std::ptr::null(),
            command: std::ptr::null(),
            host_key: [0; 32],
            user_key: [0; 32],
            host_known: 0,
        }
    }
}
pub struct Settings {
    #[cfg(all(windows, feature = "windows-client-auth"))]
    pub(crate) client_auth: crate::windows_auth::Method,
    #[cfg(all(windows, feature = "windows-client-auth"))]
    pub(crate) win_keys: crate::windows_keys::Keys,
    pub(crate) route: Option<crate::forwarding::Route>,
    pub(crate) ping: Rc<RefCell<crate::extensions::Ping>>,
    pub(crate) sftp_pipeline: Option<Rc<RefCell<crate::sftp::Pipeline>>>,
    pub(crate) accounts: Vec<Account>,
    pub(crate) agent_forward: bool,
    pub(crate) remote_forward: Option<crate::forwarding::Config>,
    pub(crate) sftp: bool,
    pub(crate) rekey_requested: Rc<Cell<bool>>,
    pub(crate) channels: Option<crate::multiplex::Config>,
    pub(crate) security_key: Option<SecurityKey>,
    pub(crate) revoked_certificates: Vec<[u8; 32]>,
    pub host_authority: Option<HostAuthority>,
    pub(crate) user_ca: Option<UserAuthority>,
    pub poll_input: bool,
    pub policy: Policy,
    pub info: Rc<Cell<Info>>,
    pub user: Vec<u8>,
    pub command: Vec<u8>,
    pub host_key: [u8; 32],
    pub user_key: [u8; 32],
    pub host_known: bool,
}
#[repr(C)]
#[derive(Default)]
pub struct Event {
    pub data: *const u8,
    pub length: usize,
    pub value: u32,
}

#[derive(Clone, Copy, PartialEq)]
#[repr(i32)]
pub enum Kind {
    Read = 1,
    Write,
    Sign,
    Trust,
    Exec,
    Stdout,
    Stderr,
    PollInput,
    HostCertificate,
    UserCertificate,
    SecurityKeySign,
    SecurityKeyCounter,
    ChannelExec,
    ChannelOutput,
    ChannelStdout,
    ChannelStderr,
    ChannelFinished,
    ChannelWait,
    SftpRequest,
    SftpNext,
    SftpReply,
    ForwardListen,
    ForwardWait,
    ForwardData,
    ForwardEof,
    ForwardClose,
    ForwardCancel,
    AgentPermit,
    AgentStart,
    AgentConsent,
    ChannelPty,
    ChannelResize,
    ChannelService,
    ChannelStdin,
    ChannelEof,
    ChannelExitStatus,
    ChannelExitSignal,
    SessionWait,
    ChannelStarted,
    ChannelDenied,
    AuthenticatedAccount,
    SftpSchedule,
    SftpCancelledReply,
    SftpTransferCancelled,
    SftpDirectoryReady,
    SftpDirectoryEntries,
    SftpDirectoryFinished,
    TransportPong,
    ForwardConnect,
    ForwardBound,
    ForwardBindEndpoint,
    #[cfg(all(windows, feature = "windows-client-auth"))]
    Password = 52,
    #[cfg(all(windows, feature = "windows-client-auth"))]
    NewPassword,
    #[cfg(all(windows, feature = "windows-client-auth"))]
    KbdintName,
    #[cfg(all(windows, feature = "windows-client-auth"))]
    KbdintInstruction,
    #[cfg(all(windows, feature = "windows-client-auth"))]
    KbdintPrompt,
    #[cfg(all(windows, feature = "windows-client-auth"))]
    PublicKeySign = 57,
    #[cfg(all(windows, feature = "windows-client-auth"))]
    SocksRead,
    #[cfg(all(windows, feature = "windows-client-auth"))]
    SocksWrite,
    #[cfg(all(windows, feature = "windows-client-auth"))]
    SocksAuthorize,
}

pub(crate) struct Account {
    pub(crate) name: [u8; 256],
    pub(crate) key: [u8; 32],
}

struct Request {
    kind: Kind,
    value: u32,
    data: Vec<u8>,
    limit: usize,
}
#[derive(Default)]
struct Slot {
    closing: Option<Error>,
    request: Option<Request>,
    response: Option<Vec<u8>>,
    auth_banner: Vec<u8>,
}

#[cfg(all(windows, feature = "windows-client-auth"))]
impl Drop for Slot {
    fn drop(&mut self) {
        // A stop/free between reply and next must also erase a queued secret.
        if let Some(response) = self.response.as_mut() {
            zeroize::Zeroize::zeroize(response);
        }
    }
}

#[derive(Clone, Default)]
pub struct Port(Rc<RefCell<Slot>>);
impl Port {
    pub(crate) fn append_auth_banner(&self, message: &[u8]) {
        let mut slot = self.0.borrow_mut();
        let count = message.len().min(65_536 - slot.auth_banner.len());
        slot.auth_banner.extend_from_slice(&message[..count]);
    }

    pub fn closing(&self, reason: Error) {
        self.0.borrow_mut().closing = Some(reason);
    }
    pub async fn ask(&self, kind: Kind, data: Vec<u8>, limit: usize) -> Vec<u8> {
        self.channel(kind, 0, data, limit).await
    }
    pub async fn channel(&self, kind: Kind, value: u32, data: Vec<u8>, limit: usize) -> Vec<u8> {
        self.0.borrow_mut().request = Some(Request {
            kind,
            value,
            data,
            limit,
        });
        poll_fn(|_| match self.0.borrow_mut().response.take() {
            Some(data) => Poll::Ready(data),
            None => Poll::Pending,
        })
        .await
    }
    pub async fn read_byte(&self) -> u8 {
        self.ask(Kind::Read, Vec::new(), 1).await[0]
    }
    pub async fn write(&self, bytes: Vec<u8>) {
        // The driver acknowledges this slice only after all bytes reach its transport.
        self.ask(Kind::Write, bytes, 0).await;
    }
}

type Task = Pin<Box<dyn Future<Output = Result<u32>>>>;

#[derive(Default)]
pub struct Session {
    #[cfg(all(windows, feature = "windows-client-auth"))]
    client_auth: crate::windows_auth::Method,
    #[cfg(all(windows, feature = "windows-client-auth"))]
    win_keys: crate::windows_keys::Keys,
    route: Option<crate::forwarding::Route>,
    ping: Option<Rc<RefCell<crate::extensions::Ping>>>,
    sftp_pipeline: Option<Rc<RefCell<crate::sftp::Pipeline>>>,
    accounts: Vec<Account>,
    agent_forward: bool,
    remote_forward: Option<crate::forwarding::Config>,
    sftp: bool,
    // Allocated by start, so that creating a context needs no heap besides itself.
    rekey_requested: Option<Rc<Cell<bool>>>,
    channels: Option<crate::multiplex::Config>,
    security_key: Option<SecurityKey>,
    revoked_certificates: Vec<[u8; 32]>,
    poll_input: bool,
    policy: Policy,
    info: Option<Rc<Cell<Info>>>,
    port: Option<Port>,
    task: Option<Task>,
    outcome: Option<Result<u32>>,
    /// Banner text taken over from the port when the task ends or stops.
    auth_banner: Vec<u8>,
}

impl Session {
    /// The caller may borrow these bytes until the next poll or free. They stay
    /// available after the session ends and are not moved or freed by stop.
    pub fn auth_banner(&self) -> (*const u8, usize) {
        let slot;
        let banner = match &self.port {
            Some(port) => {
                slot = port.0.borrow();
                &slot.auth_banner
            }
            None => &self.auth_banner,
        };
        if banner.is_empty() {
            (std::ptr::null(), 0)
        } else {
            (banner.as_ptr(), banner.len())
        }
    }

    /// Drop the task's port but keep its banner. Moving the Vec keeps its heap
    /// buffer, so a pointer borrowed before stop remains valid.
    fn release_port(&mut self) {
        self.task = None;
        if let Some(port) = self.port.take() {
            self.auth_banner = std::mem::take(&mut port.0.borrow_mut().auth_banner);
        }
    }

    pub fn add_account(&mut self, name: &[u8], key: [u8; 32]) -> Result<()> {
        let name = crate::connection::account_id(name).ok_or(Error::Invalid)?;
        if self.task.is_some()
            || self.outcome.is_some()
            || name[0] == 0
            || self.accounts.len() >= 63
            || !crate::transport::valid_ed25519_key(&key)
            || self.accounts.iter().any(|a| a.name == name || a.key == key)
        {
            return Err(Error::Invalid);
        }
        self.accounts.push(Account { name, key });
        Ok(())
    }

    pub fn set_agent_forward(&mut self) -> Result<()> {
        if self.route.is_some()
            || self.task.is_some()
            || self.outcome.is_some()
            || self.sftp
            || self.remote_forward.is_some()
        {
            return Err(Error::Invalid);
        }
        self.agent_forward = true;
        Ok(())
    }

    pub fn set_remote_forward(&mut self, extra: Option<std::net::IpAddr>) -> Result<()> {
        if self.route.is_some()
            || self.task.is_some()
            || self.outcome.is_some()
            || self.channels.is_some()
            || self.sftp
            || self.agent_forward
        {
            return Err(Error::Invalid);
        }
        self.remote_forward = Some(crate::forwarding::Config { extra });
        Ok(())
    }

    pub fn set_sftp(&mut self) -> Result<()> {
        if self.route.is_some()
            || self.task.is_some()
            || self.outcome.is_some()
            || self.channels.is_some()
            || self.remote_forward.is_some()
            || self.agent_forward
        {
            return Err(Error::Invalid);
        }
        self.sftp = true;
        Ok(())
    }
    pub fn set_endpoint(&mut self, kind: u32, name: &[u8], port: u32) -> Result<()> {
        self.install_route(crate::forwarding::Route::new(kind, name, port)?)
    }

    #[cfg(all(windows, feature = "windows-client-auth"))]
    pub fn set_socks5(&mut self) -> Result<()> {
        if self.channels.is_some() {
            return Err(Error::Invalid);
        }
        self.install_route(crate::forwarding::Route::socks5())
    }

    fn install_route(&mut self, route: crate::forwarding::Route) -> Result<()> {
        if self.task.is_some()
            || self.outcome.is_some()
            || self.sftp
            || self.agent_forward
            || self.remote_forward.is_some()
            || self.route.is_some()
        {
            return Err(Error::Invalid);
        }
        self.route = Some(route);
        Ok(())
    }

    pub fn cancel_endpoint(&self) -> Result<()> {
        if self.task.is_none() {
            return Err(Error::Invalid);
        }
        self.route.as_ref().ok_or(Error::Invalid)?.cancel()
    }
    pub fn set_sftp_pipeline(&mut self, depth: u32) -> Result<()> {
        let pipeline = crate::sftp::Pipeline::new(depth)?;
        self.set_sftp()?;
        self.sftp_pipeline = Some(Rc::new(RefCell::new(pipeline)));
        Ok(())
    }

    /// # Safety
    /// For nonzero capacity, out must hold that many writable PendingInfo entries.
    pub unsafe fn sftp_pending(
        &self,
        out: *mut crate::sftp::PendingInfo,
        capacity: usize,
    ) -> Result<i32> {
        let pipeline = self.sftp_pipeline.as_ref().ok_or(Error::Invalid)?.borrow();
        if capacity != 0 && out.is_null() {
            return Err(Error::Invalid);
        }
        for (i, request) in pipeline.snapshot().take(capacity).enumerate() {
            unsafe {
                out.add(i).write(request);
            }
        }
        Ok(pipeline.pending.len() as i32)
    }
    #[cfg(test)]
    pub(crate) fn for_test(port: Port, task: Task) -> Self {
        Self {
            port: Some(port),
            task: Some(task),
            ..Self::default()
        }
    }
    pub fn request_rekey(&self) -> Result<()> {
        if self.task.is_none() || self.info().exchanges == 0 {
            return Err(Error::Invalid);
        }
        self.rekey_requested
            .as_ref()
            .ok_or(Error::Invalid)?
            .set(true);
        Ok(())
    }
    pub fn request_ping(&self, data: &[u8], timeout_ms: u32) -> Result<()> {
        if self.task.is_none() {
            return Err(Error::Invalid);
        }
        self.ping
            .as_ref()
            .ok_or(Error::Invalid)?
            .borrow_mut()
            .request(data, timeout_ms)
    }
    fn check_channels(&self, window: u32) -> Result<()> {
        if self.task.is_some()
            || self.outcome.is_some()
            || self.sftp
            || self.remote_forward.is_some()
            || !(1..=65536).contains(&window)
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }

    /// # Safety
    /// The request and its non-null fields must be readable as documented in the C header.
    pub unsafe fn add_session(
        &mut self,
        request: *const SessionRequest,
        window: u32,
    ) -> Result<()> {
        self.push_channel(unsafe { ChannelRequest::copy_from(request)? }, window)
    }

    pub fn add_directory_channel(&mut self, depth: u32, window: u32) -> Result<()> {
        if !(1..=16).contains(&depth) {
            return Err(Error::Invalid);
        }
        self.push_channel(
            ChannelRequest {
                service: crate::interactive::Service::Subsystem,
                argument: b"sftp".to_vec(),
                pty: None,
                directory_depth: Some(depth as usize),
            },
            window,
        )
    }

    fn push_channel(&mut self, request: ChannelRequest, window: u32) -> Result<()> {
        self.check_channels(window)?;
        if self.channels.as_ref().is_some_and(|c| {
            !c.interactive
                || c.window != window
                || c.requests.len() >= crate::multiplex::MAX_CHANNELS
        }) {
            return Err(Error::Invalid);
        }
        self.channels
            .get_or_insert_with(|| crate::multiplex::Config::interactive(window))
            .requests
            .push(request);
        Ok(())
    }

    pub fn set_session_handler(&mut self, window: u32) -> Result<()> {
        self.check_channels(window)?;
        if self.channels.is_some() {
            return Err(Error::Invalid);
        }
        self.channels = Some(crate::multiplex::Config::interactive(window));
        Ok(())
    }
    /// # Safety
    /// commands must point to count readable pointers to NUL-terminated strings.
    pub unsafe fn set_exec_channels(
        &mut self,
        commands: *const *const c_char,
        count: usize,
        window: u32,
    ) -> Result<()> {
        self.check_channels(window)?;
        if commands.is_null()
            || self.channels.as_ref().is_some_and(|c| c.interactive)
            || !(1..=crate::multiplex::MAX_CHANNELS).contains(&count)
        {
            return Err(Error::Invalid);
        }
        let mut copied = Vec::with_capacity(count);
        for &cmd in unsafe { std::slice::from_raw_parts(commands, count) } {
            if cmd.is_null() {
                return Err(Error::Invalid);
            }
            let bytes = unsafe { CStr::from_ptr(cmd) }.to_bytes();
            if bytes.is_empty() || bytes.len() > 1024 {
                return Err(Error::Invalid);
            }
            copied.push(ChannelRequest::exec(bytes));
        }
        self.channels = Some(crate::multiplex::Config {
            requests: copied,
            window,
            interactive: false,
        });
        Ok(())
    }
    #[cfg(all(windows, feature = "windows-client-auth"))]
    pub fn set_rsa_host_key(&mut self, blob: &[u8]) -> Result<()> {
        if self.task.is_some() || self.outcome.is_some() {
            return Err(Error::Invalid);
        }
        self.win_keys.set_host(blob)
    }

    #[cfg(all(windows, feature = "windows-client-auth"))]
    fn check_login_identity(&self) -> Result<()> {
        if self.task.is_some()
            || self.outcome.is_some()
            || self.security_key.is_some()
            || self.win_keys.has_login()
            || self.client_auth != crate::windows_auth::Method::PublicKey
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }

    #[cfg(all(windows, feature = "windows-client-auth"))]
    pub fn set_public_key_blob(&mut self, blob: &[u8], require_uv: u32) -> Result<()> {
        self.check_login_identity()?;
        self.win_keys.set_public(blob, require_uv)
    }

    #[cfg(all(windows, feature = "windows-client-auth"))]
    pub fn set_rsa_key_file(&mut self, file: &[u8], pass: &[u8], limit: u32) -> Result<()> {
        self.check_login_identity()?;
        self.win_keys.set_file(file, pass, limit)
    }

    #[cfg(all(windows, feature = "windows-client-auth"))]
    pub fn set_auth_method(&mut self, method: u32) -> Result<()> {
        if self.task.is_some() || self.outcome.is_some() || self.security_key.is_some() {
            return Err(Error::Invalid);
        }
        if self.win_keys.has_login() {
            return Err(Error::Invalid);
        }
        self.client_auth = crate::windows_auth::Method::try_from(method)?;
        Ok(())
    }

    pub fn set_security_key(&mut self, application: &[u8], require_uv: bool) -> Result<()> {
        if self.task.is_some() || self.outcome.is_some() {
            return Err(Error::Invalid);
        }
        #[cfg(all(windows, feature = "windows-client-auth"))]
        if self.client_auth != crate::windows_auth::Method::PublicKey || self.win_keys.has_login() {
            return Err(Error::Invalid);
        }
        self.security_key = Some(SecurityKey::new(application, require_uv)?);
        Ok(())
    }
    /// # Safety
    /// For nonzero count, fingerprints must point to count readable SHA-256 digests.
    pub unsafe fn set_revoked_certificates(
        &mut self,
        fingerprints: *const [u8; 32],
        count: usize,
    ) -> Result<()> {
        if self.task.is_some()
            || self.outcome.is_some()
            || count > 65_536
            || (count != 0 && fingerprints.is_null())
        {
            return Err(Error::Invalid);
        }
        let mut entries = Vec::new();
        if count != 0 {
            entries
                .try_reserve_exact(count)
                .map_err(|_| Error::KeyLimit)?;
            entries.extend_from_slice(unsafe { std::slice::from_raw_parts(fingerprints, count) });
            entries.sort_unstable();
            entries.dedup();
        }
        self.revoked_certificates = entries;
        Ok(())
    }
    /// # Safety
    /// policy must be readable for the byte count in its leading size field.
    pub unsafe fn configure_from(&mut self, policy: *const Policy) -> Result<()> {
        if policy.is_null() {
            return Err(Error::Invalid);
        }
        let policy =
            unsafe { crate::profile::read_versioned(policy, Policy::default(), Policy::V1_SIZE)? };
        self.configure(policy)
    }
    pub fn configure(&mut self, policy: Policy) -> Result<()> {
        if self.task.is_some() || self.outcome.is_some() {
            return Err(Error::Invalid);
        }
        self.policy = policy.normalized()?;
        self.poll_input = true;
        Ok(())
    }
    pub fn info(&self) -> Info {
        self.info
            .as_ref()
            .map_or_else(Info::default, |info| info.get())
    }
    /// # Safety
    /// config must point to a readable versioned configuration with NUL-terminated strings.
    pub unsafe fn start(&mut self, config: *const Config, server: bool) -> Result<()> {
        unsafe { self.start_inner(config, server, None, None) }
    }
    /// # Safety
    /// Follow the contract of start.
    pub unsafe fn start_host_certificate(
        &mut self,
        config: *const Config,
        hostname: &[u8],
        ca: [u8; 32],
    ) -> Result<()> {
        let trust = HostAuthority::new(hostname, ca)?;
        unsafe { self.start_inner(config, false, Some(trust), None) }
    }
    /// # Safety
    /// Follow the contract of start.
    pub unsafe fn start_user_certificate(
        &mut self,
        config: *const Config,
        ca: [u8; 32],
    ) -> Result<()> {
        unsafe { self.start_certificate_policy(config, ca, None) }
    }
    /// # Safety
    /// Follow the contract of start.
    pub unsafe fn start_certificate_policy(
        &mut self,
        config: *const Config,
        ca: [u8; 32],
        account_permissions: Option<u32>,
    ) -> Result<()> {
        if account_permissions.unwrap_or(0) & !(PORT_FORWARDING | PERMIT_PTY) != 0 {
            return Err(Error::Invalid);
        }
        let authority = UserAuthority {
            key: ca,
            account_permissions,
        };
        unsafe { self.start_inner(config, true, None, Some(authority)) }
    }
    unsafe fn start_inner(
        &mut self,
        config: *const Config,
        server: bool,
        host_authority: Option<HostAuthority>,
        user_ca: Option<UserAuthority>,
    ) -> Result<()> {
        if self.task.is_some() || self.outcome.is_some() || config.is_null() {
            return Err(Error::Invalid);
        }
        let c =
            unsafe { crate::profile::read_versioned(config, Config::default(), Config::V1_SIZE)? };
        let uses_login_key = user_ca.is_none();
        #[cfg(all(windows, feature = "windows-client-auth"))]
        if self.win_keys.host.is_some()
            && (server
                || host_authority.is_some()
                || c.host_known != 0
                || c.host_key != [0; 32]
                || self.agent_forward)
        {
            return Err(Error::Invalid);
        }
        #[cfg(all(windows, feature = "windows-client-auth"))]
        let uses_login_key = if self.client_auth != crate::windows_auth::Method::PublicKey
            || self.win_keys.has_login()
        {
            if server || c.user_key != [0; 32] || self.security_key.is_some() {
                return Err(Error::Invalid);
            }
            false
        } else {
            uses_login_key
        };
        let uses_host_key = server || (host_authority.is_none() && c.host_known != 0);
        let interactive = self.channels.as_ref().is_some_and(|c| c.interactive);
        if (self.agent_forward && self.channels.as_ref().is_some_and(|c| c.interactive))
            || (self.route.is_some()
                && ((!server && self.channels.is_some()) || !self.accounts.is_empty()))
            || (uses_host_key && !crate::transport::valid_ed25519_key(&c.host_key))
            || (uses_login_key && !crate::transport::valid_ed25519_key(&c.user_key))
            || user_ca
                .as_ref()
                .is_some_and(|ca| !crate::transport::valid_ed25519_key(&ca.key))
            || c.user.is_null()
            || (c.command.is_null() && !interactive)
            || (host_authority.is_some() && c.host_known != 0)
            || (user_ca.is_some() && c.user_key != [0; 32])
            || (user_ca.is_some() && self.security_key.is_some())
            || (!self.revoked_certificates.is_empty()
                && host_authority.is_none()
                && user_ca.is_none())
        {
            return Err(Error::Invalid);
        }
        let user = unsafe { CStr::from_ptr(c.user) }.to_bytes();
        if !self.accounts.is_empty()
            && (!server
                || !(interactive || self.sftp)
                || user_ca.is_some()
                || self.security_key.is_some()
                || self.accounts.iter().any(|a| {
                    a.key == c.user_key || Some(a.name) == crate::connection::account_id(user)
                }))
        {
            return Err(Error::Invalid);
        }
        let command = if c.command.is_null() {
            &[][..]
        } else {
            unsafe { CStr::from_ptr(c.command) }.to_bytes()
        };
        if user.is_empty()
            || user.len() > 255
            || (command.is_empty() && !interactive)
            || command.len() > 1024
        {
            return Err(Error::Invalid);
        }
        let info = Rc::new(Cell::new(Info::default()));
        self.info = Some(info.clone());
        let rekey_requested = Rc::new(Cell::new(false));
        self.rekey_requested = Some(rekey_requested.clone());
        let cfg = Settings {
            #[cfg(all(windows, feature = "windows-client-auth"))]
            client_auth: self.client_auth,
            #[cfg(all(windows, feature = "windows-client-auth"))]
            win_keys: std::mem::take(&mut self.win_keys),
            route: self.route.clone(),
            ping: self.ping.insert(Rc::default()).clone(),
            sftp_pipeline: self.sftp_pipeline.clone(),
            accounts: std::mem::take(&mut self.accounts),
            agent_forward: self.agent_forward,
            remote_forward: self.remote_forward,
            sftp: self.sftp,
            rekey_requested,
            channels: self.channels.take(),
            security_key: self.security_key.take(),
            revoked_certificates: std::mem::take(&mut self.revoked_certificates),
            host_authority,
            user_ca,
            info,
            policy: self.policy,
            poll_input: self.poll_input,
            user: user.to_vec(),
            command: command.to_vec(),
            host_key: c.host_key,
            user_key: c.user_key,
            host_known: c.host_known != 0,
        };
        let port = Port::default();
        self.task = Some(Box::pin(crate::connection::run(port.clone(), cfg, server)));
        self.port = Some(port);
        Ok(())
    }
    pub fn poll_event(&mut self) -> (i32, Event) {
        if self.task.is_some() && self.ping.as_ref().is_some_and(|p| p.borrow().expired()) {
            let _ = self.stop(Error::Timeout as i32);
        }
        let mut event = Event::default();
        if let Some(task) = self.task.as_mut() {
            if let Poll::Ready(result) = task.as_mut().poll(&mut Context::from_waker(Waker::noop()))
            {
                self.outcome = Some(result);
                self.release_port();
            }
        }
        if let Some(port) = &self.port {
            let slot = port.0.borrow();
            let Some(r) = &slot.request else {
                return (Error::Invalid as i32, event);
            };
            event.data = r.data.as_ptr();
            event.value = r.value;
            event.length = if r.kind == Kind::Read {
                r.limit
            } else {
                r.data.len()
            };
            return (r.kind as i32, event);
        }
        let kind = match self.outcome {
            Some(Ok(code)) => {
                event.value = code;
                0
            }
            Some(Err(error)) => error as i32,
            None => Error::Invalid as i32,
        };
        (kind, event)
    }
    /// # Safety
    /// For nonzero len, ptr must point to len readable bytes.
    pub unsafe fn reply(&mut self, ptr: *const u8, len: usize) -> Result<()> {
        let mut slot = self.port.as_ref().ok_or(Error::Invalid)?.0.borrow_mut();
        let req = slot.request.as_ref().ok_or(Error::Invalid)?;
        let valid = match req.kind {
            #[cfg(all(windows, feature = "windows-client-auth"))]
            Kind::PublicKeySign => (1..=req.limit).contains(&len),
            #[cfg(all(windows, feature = "windows-client-auth"))]
            Kind::SocksRead => len <= req.limit,
            #[cfg(all(windows, feature = "windows-client-auth"))]
            Kind::SocksAuthorize => len == 1,
            #[cfg(all(windows, feature = "windows-client-auth"))]
            Kind::Password | Kind::NewPassword => (1..=req.limit).contains(&len),
            #[cfg(all(windows, feature = "windows-client-auth"))]
            Kind::KbdintPrompt => len <= req.limit,
            Kind::PollInput => len <= 1,
            Kind::SftpRequest => (5..=req.limit).contains(&len),
            Kind::SftpNext => len == 0 || (5..=req.limit).contains(&len),
            Kind::SftpSchedule => len <= req.limit,
            Kind::SftpDirectoryEntries => len <= 1,
            Kind::ForwardListen => len == 0 || len == 4,
            Kind::ForwardConnect => len == 1,
            Kind::ForwardBindEndpoint => len == 0 || len == req.limit,
            Kind::AgentPermit | Kind::AgentConsent => len == 1,
            Kind::ForwardWait => (1..=req.limit).contains(&len),
            Kind::Read => (1..=req.limit).contains(&len),
            Kind::Sign => len == 64,
            Kind::SecurityKeySign => len == SIGNATURE_LEN,
            Kind::HostCertificate | Kind::UserCertificate | Kind::SecurityKeyCounter => len == 1,
            Kind::Exec => (12..=65_548).contains(&len),
            Kind::ChannelOutput => len <= req.limit.max(5),
            Kind::ChannelStdout | Kind::ChannelStderr | Kind::ChannelStdin => len == 0 || len == 4,
            Kind::ChannelPty | Kind::ChannelService | Kind::AuthenticatedAccount => len == 1,
            Kind::SessionWait => len <= req.limit,
            Kind::ChannelWait => matches!(len, 0 | 1 | 4 | 8),
            _ => len == 0,
        };
        if !valid || (len > 0 && ptr.is_null()) {
            return Err(Error::Invalid);
        }
        let reply = if len == 0 {
            Vec::new()
        } else {
            let bytes = unsafe { std::slice::from_raw_parts(ptr, len) };
            #[cfg(all(windows, feature = "windows-client-auth"))]
            if matches!(
                req.kind,
                Kind::Password | Kind::NewPassword | Kind::KbdintPrompt
            ) && std::str::from_utf8(bytes).is_err()
            {
                return Err(Error::Invalid);
            }
            bytes.to_vec()
        };
        if req.kind == Kind::SftpSchedule {
            self.sftp_pipeline
                .as_ref()
                .ok_or(Error::Invalid)?
                .borrow_mut()
                .accept_action(&reply)?;
        }
        slot.request = None;
        slot.response = Some(reply);
        Ok(())
    }
    pub fn stop(&mut self, why: i32) -> Result<()> {
        let error = match why {
            -9 => Error::Closed,
            -10 => Error::Timeout,
            -11 => Error::Cancelled,
            -16 if self.port.as_ref().is_some_and(|p| {
                p.0.borrow().request.as_ref().is_some_and(|r| {
                    #[cfg(all(windows, feature = "windows-client-auth"))]
                    if r.kind == Kind::PublicKeySign {
                        return true;
                    }
                    r.kind == Kind::SecurityKeySign
                })
            }) =>
            {
                Error::SignerRefused
            }
            _ => return Err(Error::Invalid),
        };
        if self.outcome.is_none() {
            let error = self
                .port
                .as_ref()
                .and_then(|p| p.0.borrow().closing)
                .unwrap_or(error);
            self.release_port();
            #[cfg(all(windows, feature = "windows-client-auth"))]
            {
                self.win_keys = Default::default();
            }
            self.outcome = Some(Err(error));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn additional_accounts_cannot_shadow_the_primary_login_or_key() {
        use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
        let name = c"operator";
        let first = ED25519_BASEPOINT_POINT.compress().to_bytes();
        let second = (ED25519_BASEPOINT_POINT + ED25519_BASEPOINT_POINT)
            .compress()
            .to_bytes();
        let mut session = Session::default();
        session.set_session_handler(512).unwrap();
        session.add_account(b"archive", second).unwrap();
        assert_eq!(session.add_account(b"archive", first), Err(Error::Invalid));
        assert_eq!(session.add_account(b"another", second), Err(Error::Invalid));
        let mut cfg = Config {
            size: std::mem::size_of::<Config>(),
            user: name.as_ptr(),
            command: std::ptr::null(),
            host_key: first,
            user_key: second,
            host_known: 1,
        };
        assert_eq!(unsafe { session.start(&cfg, true) }, Err(Error::Invalid));
        cfg.user_key = first;
        cfg.user = c"archive".as_ptr();
        assert_eq!(unsafe { session.start(&cfg, true) }, Err(Error::Invalid));
        cfg.user = name.as_ptr();
        unsafe { session.start(&cfg, true) }.unwrap();
        assert_eq!(session.add_account(b"late", first), Err(Error::Invalid));
    }

    #[test]
    fn revocation_list_is_owned_and_replaced_only_before_start() {
        let mut session = Session::default();
        let mut entries = [[9; 32], [1; 32], [9; 32]];
        let null = std::ptr::null();
        let cfg = Config {
            size: std::mem::size_of::<Config>(),
            user: c"user".as_ptr(),
            command: c"test".as_ptr(),
            host_key: [0; 32],
            user_key: curve25519_dalek::constants::ED25519_BASEPOINT_COMPRESSED.to_bytes(),
            host_known: 0,
        };
        unsafe {
            session
                .set_revoked_certificates(entries.as_ptr(), entries.len())
                .unwrap();
            entries.fill([0; 32]);
            assert_eq!(
                session.set_revoked_certificates(null, 1),
                Err(Error::Invalid)
            );
            assert_eq!(
                session.set_revoked_certificates(null, 65537),
                Err(Error::Invalid)
            );
            assert_eq!(session.start(&cfg, false), Err(Error::Invalid));
            assert_eq!(session.revoked_certificates, [[1; 32], [9; 32]]);
            session
                .set_revoked_certificates(entries.as_ptr(), 1)
                .unwrap();
            assert_eq!(session.revoked_certificates, [[0; 32]]);
            session.set_revoked_certificates(null, 0).unwrap();
            session.start(&cfg, false).unwrap();
            assert_eq!(
                session.set_revoked_certificates(null, 0),
                Err(Error::Invalid)
            );
        }
    }
}
