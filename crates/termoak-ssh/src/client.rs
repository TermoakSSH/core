//! SSH connection: TCP or through jump hosts, host verification and authentication.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use russh::client::{self, Handle, KeyboardInteractiveAuthResponse, Msg, Session};
use russh::keys::{Algorithm, EcdsaCurve, HashAlg, PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh::{Channel, ChannelStream, Disconnect};
use serde::{Deserialize, Serialize};
use termoak_core::access::HostCaTrust;
use termoak_core::resolve::ResolvedHost;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;

use crate::ca::{HostCertCheck, check_host_certificate, unix_now};
use crate::error::{Result, SshError};
use crate::forward::{self, ForwardStatsInner};
use crate::keys::{self, algorithm_name, fingerprint};
use crate::prompt::{AuthPrompter, NoPrompter, Prompt};
use crate::verify::HostKeyVerifier;

/// Connection options.
#[derive(Clone)]
pub struct ConnectOptions {
    pub verifier: Arc<dyn HostKeyVerifier>,
    pub prompter: Arc<dyn AuthPrompter>,
    pub connect_timeout: Duration,
    /// Try the keys of the local SSH agent (`SSH_AUTH_SOCK`, Pageant...).
    pub use_agent: bool,
    /// Opens the first connection of hosts with a private network
    /// (`settings.network_id`); without it they fail with
    /// `network_unavailable` (see [`crate::net`]).
    pub dialer: Option<crate::net::Dialer>,
    /// Signs with FIDO2 security keys (sk keys). Without it, a host whose
    /// key is a security key fails with `security_key_required`.
    pub security_key: Option<Arc<dyn crate::sk::SecurityKeySigner>>,
    /// What the connection is for (shown with security key requests:
    /// `connect` on a device; on the server `server_session`, `test` and
    /// `server` for pooled connections: `/exec`, SFTP and the AI).
    pub purpose: String,
    /// Server session id (shown with security key requests).
    pub session_id: Option<String>,
}

impl ConnectOptions {
    pub fn new(verifier: Arc<dyn HostKeyVerifier>) -> Self {
        Self {
            verifier,
            prompter: Arc::new(NoPrompter),
            connect_timeout: Duration::from_secs(15),
            use_agent: false,
            dialer: None,
            security_key: None,
            purpose: "connect".into(),
            session_id: None,
        }
    }

    /// Signer for security keys (sk keys).
    pub fn with_security_key(
        mut self,
        signer: Option<Arc<dyn crate::sk::SecurityKeySigner>>,
    ) -> Self {
        self.security_key = signer;
        self
    }

    /// What the connection is for (and its server session, if any).
    pub fn with_purpose(mut self, purpose: &str, session_id: Option<String>) -> Self {
        self.purpose = purpose.to_string();
        self.session_id = session_id;
        self
    }

    /// Dialer for hosts with a private network.
    pub fn with_dialer(mut self, dialer: Option<crate::net::Dialer>) -> Self {
        self.dialer = dialer;
        self
    }

    pub fn with_prompter(mut self, prompter: Arc<dyn AuthPrompter>) -> Self {
        self.prompter = prompter;
        self
    }

    pub fn with_agent(mut self, use_agent: bool) -> Self {
        self.use_agent = use_agent;
        self
    }
}

/// Details of an established connection.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectionInfo {
    pub label: String,
    pub address: String,
    pub port: u16,
    pub username: String,
    pub server_key_type: Option<String>,
    pub server_fingerprint: Option<String>,
    /// Fingerprint of the host CA that vouched for the key (0.8). `None`:
    /// known hosts did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_ca: Option<String>,
    pub banner: Option<String>,
    /// Jump hosts traversed (labels), in order.
    pub via: Vec<String>,
}

#[derive(Default)]
struct HandlerState {
    rejection: Mutex<Option<SshError>>,
    server_key: Mutex<Option<(String, String)>>,
    server_ca: Mutex<Option<String>>,
    banner: Mutex<Option<String>>,
}

/// Destination of a remote tunnel (`-R`).
#[derive(Clone)]
pub(crate) struct RemoteTarget {
    pub host: String,
    pub port: u16,
    pub stats: Arc<ForwardStatsInner>,
}

/// Active remote tunnels of a connection: (address, port) → local destination.
#[derive(Default)]
pub(crate) struct RemoteForwards {
    map: Mutex<HashMap<(String, u32), RemoteTarget>>,
}

impl RemoteForwards {
    pub(crate) fn insert(&self, address: &str, port: u32, target: RemoteTarget) {
        self.map.lock().insert((address.to_string(), port), target);
    }

    pub(crate) fn remove(&self, address: &str, port: u32) {
        self.map.lock().remove(&(address.to_string(), port));
    }

    fn lookup(&self, address: &str, port: u32) -> Option<RemoteTarget> {
        let map = self.map.lock();
        map.get(&(address.to_string(), port))
            .or_else(|| {
                // Some servers report a different address (e.g. "localhost").
                map.iter().find(|((_, p), _)| *p == port).map(|(_, t)| t)
            })
            .cloned()
    }
}

pub(crate) struct ClientHandler {
    host: String,
    port: u16,
    /// Host CA of the hop's vault.
    host_ca: Option<HostCaTrust>,
    verifier: Arc<dyn HostKeyVerifier>,
    prompter: Arc<dyn AuthPrompter>,
    state: Arc<HandlerState>,
    forwards: Arc<RemoteForwards>,
}

impl ClientHandler {
    /// Whether the host is who it says: its certificate, or known hosts.
    async fn check_host(&self, presented: &PublicKeyOrCertificate) -> Result<()> {
        let key = presented.public_key();
        let revoked = || SshError::HostCertificateRevoked {
            host: format!("{}:{}", self.host, self.port),
        };
        if let Some(trust) = &self.host_ca {
            if trust.revoked_keys.contains(&fingerprint(&key)) {
                return Err(revoked());
            }
            if let PublicKeyOrCertificate::Certificate(cert) = presented {
                match check_host_certificate(trust, cert, &self.host, unix_now()) {
                    HostCertCheck::Trusted(ca) => {
                        *self.state.server_ca.lock() = Some(ca);
                        return Ok(());
                    }
                    HostCertCheck::Revoked => return Err(revoked()),
                    HostCertCheck::Ignored(reason) => {
                        tracing::info!(host = %self.host, reason, "host certificate ignored");
                    }
                }
            }
        }
        self.verifier.verify(&self.host, self.port, &key).await
    }
}

impl client::Handler for ClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let key = server_public_key.public_key();
        *self.state.server_key.lock() = Some((algorithm_name(&key), fingerprint(&key)));
        match self.check_host(server_public_key).await {
            Ok(()) => Ok(true),
            Err(e) => {
                tracing::warn!(host = %self.host, port = self.port, error = %e, "host key rejected");
                *self.state.rejection.lock() = Some(e);
                Ok(false)
            }
        }
    }

    async fn auth_banner(
        &mut self,
        banner: &str,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        *self.state.banner.lock() = Some(banner.to_string());
        self.prompter.banner(&self.host, banner).await;
        Ok(())
    }

    async fn server_channel_open_forwarded_tcpip(
        &mut self,
        channel: Channel<Msg>,
        connected_address: &str,
        connected_port: u32,
        originator_address: &str,
        originator_port: u32,
        reply: client::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        match self.forwards.lookup(connected_address, connected_port) {
            Some(target) => {
                tracing::debug!(
                    from = %format!("{originator_address}:{originator_port}"),
                    to = %format!("{}:{}", target.host, target.port),
                    "incoming connection on remote tunnel"
                );
                reply.accept().await;
                tokio::spawn(forward::pipe_remote(channel, target));
            }
            None => {
                reply
                    .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
                    .await;
            }
        }
        Ok(())
    }
}

/// Authenticated SSH connection. Shared with `Arc`.
pub struct Connection {
    handle: Handle<ClientHandler>,
    info: ConnectionInfo,
    forwards: Arc<RemoteForwards>,
    /// Jump connections that must stay alive.
    _jumps: Vec<Arc<Connection>>,
    /// Address of the host when it is reached directly.
    peer: Option<SocketAddr>,
}

impl std::fmt::Debug for Connection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Connection")
            .field("info", &self.info)
            .finish()
    }
}

impl Connection {
    /// Connects to the resolved host, going through its jump hosts if any.
    pub async fn connect(target: &ResolvedHost, opts: &ConnectOptions) -> Result<Arc<Connection>> {
        let hops: Vec<&ResolvedHost> = target.jumps.iter().chain(std::iter::once(target)).collect();
        // Telnet hosts (and later protocols) are not SSH servers.
        if let Some(hop) = hops.iter().find(|h| !h.host.protocol.is_ssh()) {
            return Err(SshError::Unsupported(if hop.host.protocol.is_telnet() {
                format!(
                    "{} is a Telnet host: SSH features (SFTP, tunnels, jump hosts, server sessions) are not available",
                    hop.host.label
                )
            } else {
                format!(
                    "{} uses a protocol this version does not know ({})",
                    hop.host.label, hop.host.protocol
                )
            }));
        }
        // The first connection: through the network of the first jump host
        // (or the host's), else its proxy, else TCP.
        let mut jumps: Vec<Arc<Connection>> = Vec::new();
        let last = hops.len() - 1;
        for (i, hop) in hops.into_iter().enumerate() {
            let mut conn = match jumps.last() {
                None => {
                    let (stream, peer) = crate::net::open_first_hop(
                        target,
                        opts.dialer.as_ref(),
                        opts.connect_timeout,
                    )
                    .await?;
                    let mut conn = connect_stream(hop, opts, stream).await?;
                    conn.peer = peer;
                    conn
                }
                Some(prev) => {
                    let stream = prev
                        .direct_tcpip(&hop.host.address, hop.port)
                        .await
                        .map_err(|e| SshError::Connect {
                            target: format!("{}:{}", hop.host.address, hop.port),
                            reason: format!("via {}: {e}", prev.info.label),
                        })?;
                    connect_stream(hop, opts, stream).await?
                }
            };
            conn.info.via = jumps.iter().map(|j| j.info.label.clone()).collect();
            if i == last {
                conn._jumps = jumps;
                return Ok(Arc::new(conn));
            }
            jumps.push(Arc::new(conn));
        }
        unreachable!("there is always at least one hop")
    }

    pub fn info(&self) -> &ConnectionInfo {
        &self.info
    }

    /// Address of the host when nothing is in between: `None` through jump
    /// hosts, a proxy or a private network.
    pub fn direct_peer(&self) -> Option<SocketAddr> {
        self.peer
    }

    pub fn is_closed(&self) -> bool {
        self.handle.is_closed()
    }

    /// Opens a session channel (for exec, shell or subsystems).
    pub async fn open_session_channel(&self) -> Result<Channel<Msg>> {
        if self.is_closed() {
            return Err(SshError::Closed);
        }
        Ok(self.handle.channel_open_session().await?)
    }

    /// Opens a `direct-tcpip` channel to `host:port` from the server.
    pub async fn direct_tcpip(&self, host: &str, port: u16) -> Result<ChannelStream<Msg>> {
        if self.is_closed() {
            return Err(SshError::Closed);
        }
        let channel = self
            .handle
            .channel_open_direct_tcpip(host, port as u32, "127.0.0.1", 0)
            .await?;
        Ok(channel.into_stream())
    }

    /// Sends a keep-alive (useful to check whether the connection is still alive).
    pub async fn ping(&self) -> Result<()> {
        Ok(self.handle.send_keepalive(true).await?)
    }

    /// Round trip to the server (through the jump hosts, if any): the time it
    /// takes to answer a `keepalive@openssh.com` global request on this same
    /// connection. No channel is opened and the terminals are not disturbed.
    /// Most servers answer it with a failure, which counts as an answer too.
    /// The request waits behind whatever this connection is already sending,
    /// as typing does.
    pub async fn latency(&self, timeout: Duration) -> Result<Duration> {
        if self.is_closed() {
            return Err(SshError::Closed);
        }
        let started = std::time::Instant::now();
        tokio::time::timeout(timeout, self.handle.send_ping())
            .await
            .map_err(|_| SshError::Timeout(format!("waiting for {}", self.info.label)))??;
        let elapsed = started.elapsed();
        // The wait also ends when the connection drops (no answer is coming).
        if self.is_closed() {
            return Err(SshError::Closed);
        }
        Ok(elapsed)
    }

    pub async fn disconnect(&self) {
        let _ = self
            .handle
            .disconnect(Disconnect::ByApplication, "closed by the user", "en")
            .await;
    }

    pub(crate) fn handle(&self) -> &Handle<ClientHandler> {
        &self.handle
    }

    pub(crate) fn remote_forwards(&self) -> &Arc<RemoteForwards> {
        &self.forwards
    }
}

pub(crate) async fn tcp_connect(address: &str, port: u16, timeout: Duration) -> Result<TcpStream> {
    let target = format!("{address}:{port}");
    let stream = tokio::time::timeout(timeout, TcpStream::connect((address, port)))
        .await
        .map_err(|_| SshError::Timeout(format!("connecting to {target}")))?
        .map_err(|e| SshError::Connect {
            target: target.clone(),
            reason: e.to_string(),
        })?;
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

/// Key exchanges offered: the library's, then the ones only some servers have
/// (FIPS systems, older appliances). The first both sides know is used.
fn key_exchanges() -> Vec<russh::kex::Name> {
    use russh::kex;
    let mut list = russh::Preferred::DEFAULT.kex.to_vec();
    list.extend([
        kex::MLKEM768NISTP256_SHA256,
        kex::MLKEM1024NISTP384_SHA384,
        kex::ECDH_SHA2_NISTP256,
        kex::ECDH_SHA2_NISTP384,
        kex::ECDH_SHA2_NISTP521,
        kex::DH_G16_SHA512,
        kex::DH_G18_SHA512,
        kex::DH_G17_SHA512,
        kex::DH_G15_SHA512,
    ]);
    list
}

/// Host certificates this version can check, best first.
fn certificate_algorithms() -> Vec<Algorithm> {
    let ecdsa = |curve| Algorithm::Ecdsa { curve };
    let rsa = |hash| Algorithm::Rsa { hash: Some(hash) };
    vec![
        Algorithm::Ed25519,
        ecdsa(EcdsaCurve::NistP256),
        ecdsa(EcdsaCurve::NistP384),
        ecdsa(EcdsaCurve::NistP521),
        rsa(HashAlg::Sha512),
        rsa(HashAlg::Sha256),
    ]
}

async fn connect_stream<S>(
    hop: &ResolvedHost,
    opts: &ConnectOptions,
    stream: S,
) -> Result<Connection>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let keepalive = hop.settings.keepalive_secs.unwrap_or(30);
    let mut config = client::Config::default();
    config.client_id =
        russh::SshId::Standard(format!("SSH-2.0-Termoak_{}", env!("CARGO_PKG_VERSION")).into());
    config.keepalive_interval = (keepalive > 0).then(|| Duration::from_secs(keepalive as u64));
    config.keepalive_max = 3;
    config.nodelay = true;
    config.preferred.kex = key_exchanges().into();
    let host_ca = hop.host_ca.clone().filter(|t| !t.keys.is_empty());
    if host_ca.is_some() {
        // Asked for only when there is a CA to check them with: otherwise a
        // certificate could hide the key known hosts has.
        config.preferred.host_key_certificates = certificate_algorithms().into();
    }
    let config = Arc::new(config);
    let state = Arc::new(HandlerState::default());
    let forwards = Arc::new(RemoteForwards::default());
    let handler = ClientHandler {
        host: hop.host.address.clone(),
        port: hop.port,
        host_ca,
        verifier: opts.verifier.clone(),
        prompter: opts.prompter.clone(),
        state: state.clone(),
        forwards: forwards.clone(),
    };
    let target = format!("{}:{}", hop.host.address, hop.port);
    let handshake = tokio::time::timeout(
        opts.connect_timeout + Duration::from_secs(15),
        client::connect_stream(config, stream, handler),
    )
    .await
    .map_err(|_| SshError::Timeout(format!("negotiating SSH with {target}")))?;
    let mut handle = match handshake {
        Ok(h) => h,
        Err(e) => {
            if let Some(rejection) = state.rejection.lock().take() {
                return Err(rejection);
            }
            return Err(SshError::Connect {
                target,
                reason: e.to_string(),
            });
        }
    };

    authenticate(&mut handle, hop, opts).await?;

    let server_key = state.server_key.lock().clone();
    let server_ca = state.server_ca.lock().clone();
    let banner = state.banner.lock().clone();
    Ok(Connection {
        handle,
        info: ConnectionInfo {
            label: hop.host.label.clone(),
            address: hop.host.address.clone(),
            port: hop.port,
            username: hop.username.clone(),
            server_key_type: server_key.as_ref().map(|(t, _)| t.clone()),
            server_fingerprint: server_key.map(|(_, f)| f),
            server_ca,
            banner,
            via: Vec::new(),
        },
        forwards,
        _jumps: Vec::new(),
        peer: None,
    })
}

/// Tries, in order: key, agent, password, keyboard-interactive and, if no
/// password is saved, asks the user.
async fn authenticate(
    handle: &mut Handle<ClientHandler>,
    hop: &ResolvedHost,
    opts: &ConnectOptions,
) -> Result<()> {
    let user = hop.username.clone();
    let host = hop.host.address.clone();
    let mut reasons: Vec<String> = Vec::new();

    let mut sk_error: Option<crate::sk::SkError> = None;
    if let Some(key) = &hop.key
        && crate::sk::is_security_key(&key.private_key)
    {
        match security_key_auth(handle, hop, key, opts).await? {
            SkOutcome::Success => return Ok(()),
            SkOutcome::Rejected => reasons.push(format!("security key \"{}\" rejected", key.label)),
            // Cancelled, or nothing else saved to try: stop here (asking
            // for a password after the security key failed would only
            // confuse; a server session would wait for an answer).
            SkOutcome::Failed(e)
                if e.code == crate::sk::SkErrorCode::Cancelled || hop.password.is_none() =>
            {
                return Err(e.into());
            }
            SkOutcome::Failed(e) => {
                reasons.push(format!("security key \"{}\": {}", key.label, e.message));
                sk_error = Some(e);
            }
        }
    } else if let Some(key) = &hop.key {
        let mut passphrase = key.passphrase.clone();
        if passphrase.is_none() && keys::is_encrypted(&key.private_key) {
            passphrase = opts.prompter.passphrase(&host, &key.label).await;
        }
        match keys::decode_private(&key.private_key, passphrase.as_deref()) {
            Ok(private) => {
                let private = Arc::new(private);
                let cert = key
                    .certificate
                    .as_deref()
                    .map(str::trim)
                    .filter(|c| !c.is_empty())
                    .map(russh::keys::Certificate::from_openssh);
                let result = match cert {
                    Some(Ok(cert)) => {
                        let hash = handle.best_supported_rsa_hash().await?.flatten();
                        let signer = PrivateKeyWithHashAlg::new(private.clone(), hash);
                        let r = handle
                            .authenticate_openssh_cert(user.clone(), signer, cert)
                            .await?;
                        if r.success() {
                            r
                        } else {
                            // The host may not trust the CA (or the
                            // certificate expired): the key alone may still
                            // be in its authorized_keys (0.7 phase 4b).
                            reasons.push(format!("certificate of key \"{}\" rejected", key.label));
                            handle
                                .authenticate_publickey(
                                    user.clone(),
                                    PrivateKeyWithHashAlg::new(private, hash),
                                )
                                .await?
                        }
                    }
                    Some(Err(e)) => {
                        reasons.push(format!("invalid certificate: {e}"));
                        let hash = handle.best_supported_rsa_hash().await?.flatten();
                        handle
                            .authenticate_publickey(
                                user.clone(),
                                PrivateKeyWithHashAlg::new(private, hash),
                            )
                            .await?
                    }
                    None => {
                        let hash = handle.best_supported_rsa_hash().await?.flatten();
                        handle
                            .authenticate_publickey(
                                user.clone(),
                                PrivateKeyWithHashAlg::new(private, hash),
                            )
                            .await?
                    }
                };
                if result.success() {
                    return Ok(());
                }
                reasons.push(format!("key \"{}\" rejected", key.label));
            }
            Err(e) => reasons.push(format!("key \"{}\": {e}", key.label)),
        }
    }

    if opts.use_agent {
        match agent_auth(handle, &user).await {
            Ok(true) => return Ok(()),
            Ok(false) => {}
            Err(e) => reasons.push(format!("SSH agent: {e}")),
        }
    }

    if let Some(password) = &hop.password {
        if handle
            .authenticate_password(user.clone(), password.clone())
            .await?
            .success()
        {
            return Ok(());
        }
        reasons.push("password rejected".into());
    }

    if keyboard_interactive(handle, &user, &host, hop.password.as_deref(), opts).await? {
        return Ok(());
    }

    if hop.password.is_none()
        && let Some(password) = opts.prompter.password(&host, &user).await
    {
        if handle
            .authenticate_password(user.clone(), password)
            .await?
            .success()
        {
            return Ok(());
        }
        reasons.push("entered password rejected".into());
    }

    if let Some(e) = sk_error {
        return Err(e.into());
    }
    if reasons.is_empty() {
        reasons.push("no credentials configured (key or password)".into());
    }
    Err(SshError::Auth {
        user,
        host,
        reason: reasons.join("; "),
    })
}

enum SkOutcome {
    Success,
    /// The server did not accept the key (or the signature).
    Rejected,
    /// The device (or its absence) failed.
    Failed(crate::sk::SkError),
}

/// Public key authentication with a FIDO2 security key: russh asks
/// [`crate::sk::SkAuthSigner`] for the signature (docs/SSH-PRO.md §2.1).
async fn security_key_auth(
    handle: &mut Handle<ClientHandler>,
    hop: &ResolvedHost,
    key: &termoak_core::resolve::ResolvedKey,
    opts: &ConnectOptions,
) -> Result<SkOutcome> {
    use crate::sk::{SkAuthError, SkAuthSigner, SkContext, SkError, SkErrorCode};
    let mut passphrase = key.passphrase.clone();
    if passphrase.is_none() && keys::is_encrypted(&key.private_key) {
        passphrase = opts
            .prompter
            .passphrase(&hop.host.address, &key.label)
            .await;
    }
    let sk = match crate::sk::parse_private(&key.private_key, passphrase.as_deref()) {
        Ok(Some(sk)) => sk,
        Ok(None) => return Ok(SkOutcome::Failed(SkError::invalid("not a security key"))),
        Err(e) => return Ok(SkOutcome::Failed(SkError::invalid(e.to_string()))),
    };
    let Some(signer) = opts.security_key.clone() else {
        return Ok(SkOutcome::Failed(SkError::new(
            SkErrorCode::Required,
            format!(
                "\"{}\" is a security key and none can be used here",
                key.label
            ),
        )));
    };
    let context = SkContext {
        host: hop.host.label.clone(),
        address: hop.host.address.clone(),
        username: hop.username.clone(),
        key_label: key.label.clone(),
        key_id: Some(key.id.to_string()),
        device: key.security_key.as_ref().and_then(|i| i.device.clone()),
        purpose: opts.purpose.clone(),
        session_id: opts.session_id.clone(),
    };
    let mut auth_signer = SkAuthSigner {
        key: sk.clone(),
        signer,
        context,
        error: None,
    };
    let cert = key
        .certificate
        .as_deref()
        .map(str::trim)
        .filter(|c| !c.is_empty())
        .and_then(|c| russh::keys::Certificate::from_openssh(c).ok());
    let result = match cert {
        Some(cert) => {
            let r = handle
                .authenticate_certificate_with(hop.username.clone(), cert, None, &mut auth_signer)
                .await;
            match r {
                // Certificate refused (not the device): the key alone may
                // still be authorized (one more touch).
                Ok(r) if !r.success() && auth_signer.error.is_none() => {
                    handle
                        .authenticate_publickey_with(
                            hop.username.clone(),
                            sk.public.clone(),
                            None,
                            &mut auth_signer,
                        )
                        .await
                }
                other => other,
            }
        }
        None => {
            handle
                .authenticate_publickey_with(
                    hop.username.clone(),
                    sk.public.clone(),
                    None,
                    &mut auth_signer,
                )
                .await
        }
    };
    match result {
        Ok(r) if r.success() => Ok(SkOutcome::Success),
        Ok(_) => Ok(match auth_signer.error {
            Some(e) => SkOutcome::Failed(e),
            None => SkOutcome::Rejected,
        }),
        Err(SkAuthError::Key(e)) => Ok(SkOutcome::Failed(e)),
        Err(SkAuthError::Send(_)) => Err(match auth_signer.error {
            Some(e) => e.into(),
            None => SshError::Closed,
        }),
    }
}

async fn keyboard_interactive(
    handle: &mut Handle<ClientHandler>,
    user: &str,
    host: &str,
    password: Option<&str>,
    opts: &ConnectOptions,
) -> Result<bool> {
    let mut response = handle
        .authenticate_keyboard_interactive_start(user.to_string(), None)
        .await?;
    let mut password_used = false;
    for _ in 0..16 {
        match response {
            KeyboardInteractiveAuthResponse::Success => return Ok(true),
            KeyboardInteractiveAuthResponse::Failure { .. } => return Ok(false),
            KeyboardInteractiveAuthResponse::InfoRequest {
                name,
                instructions,
                prompts,
            } => {
                let answers = if prompts.is_empty() {
                    Vec::new()
                } else if prompts.len() == 1
                    && !prompts[0].echo
                    && prompts[0].prompt.to_lowercase().contains("password")
                    && password.is_some()
                    && !password_used
                {
                    password_used = true;
                    vec![password.unwrap_or_default().to_string()]
                } else {
                    let converted: Vec<Prompt> = prompts
                        .iter()
                        .map(|p| Prompt {
                            text: p.prompt.clone(),
                            echo: p.echo,
                        })
                        .collect();
                    match opts
                        .prompter
                        .keyboard_interactive(host, &name, &instructions, &converted)
                        .await
                    {
                        Some(a) if a.len() == prompts.len() => a,
                        _ => return Ok(false),
                    }
                };
                response = handle
                    .authenticate_keyboard_interactive_respond(answers)
                    .await?;
            }
        }
    }
    Ok(false)
}

#[cfg(unix)]
async fn agent_auth(handle: &mut Handle<ClientHandler>, user: &str) -> Result<bool> {
    let mut agent = match russh::keys::agent::client::AgentClient::connect_env().await {
        Ok(a) => a,
        Err(_) => return Ok(false),
    };
    try_agent_identities(handle, user, &mut agent).await
}

#[cfg(windows)]
async fn agent_auth(handle: &mut Handle<ClientHandler>, user: &str) -> Result<bool> {
    if let Ok(mut agent) =
        russh::keys::agent::client::AgentClient::connect_named_pipe(r"\\.\pipe\openssh-ssh-agent")
            .await
        && try_agent_identities(handle, user, &mut agent).await?
    {
        return Ok(true);
    }
    match russh::keys::agent::client::AgentClient::connect_pageant().await {
        Ok(mut agent) => try_agent_identities(handle, user, &mut agent).await,
        Err(_) => Ok(false),
    }
}

#[cfg(not(any(unix, windows)))]
async fn agent_auth(_handle: &mut Handle<ClientHandler>, _user: &str) -> Result<bool> {
    Ok(false)
}

#[cfg(any(unix, windows))]
async fn try_agent_identities<S>(
    handle: &mut Handle<ClientHandler>,
    user: &str,
    agent: &mut russh::keys::agent::client::AgentClient<S>,
) -> Result<bool>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let identities = agent.request_identities().await.unwrap_or_default();
    for identity in identities {
        let key = identity.public_key().into_owned();
        let hash = handle.best_supported_rsa_hash().await?.flatten();
        if let Ok(result) = handle
            .authenticate_publickey_with(user.to_string(), key, hash, agent)
            .await
            && result.success()
        {
            return Ok(true);
        }
    }
    Ok(false)
}
