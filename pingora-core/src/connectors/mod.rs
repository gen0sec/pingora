// Copyright 2026 Cloudflare, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Connecting to servers

pub mod admission;
pub mod http;
pub mod l4;
mod local_idle;
#[cfg(feature = "any_tls")]
mod tls;
#[cfg(feature = "openssl_derived")]
pub use tls::set_keylog_hook;

#[cfg(not(feature = "any_tls"))]
use crate::tls::connectors as tls;

use crate::protocols::http::v1::ResponseParserConfig;
use crate::protocols::l4::ext::attach_connect_local_addr;
use crate::protocols::l4::stream::Stream as L4Stream;
use crate::protocols::{GetSocketDigest, Stream};
use crate::server::configuration::ServerConf;
use crate::upstreams::peer::{Peer, ALPN};

use crate::offload::OffloadRuntime;
use admission::Admission;
pub use admission::{
    AdmissionCallback, AdmissionEvent, ConnectAdmission, DialOutcome, ServedFrom, SharedAdmission,
    TripCause, CONNECT_ADMISSION_OVERFLOW,
};
pub use l4::Connect as L4Connect;
use l4::{connect as l4_connect, BindTo};
use local_idle::LocalIdle;
use log::{debug, error, warn};
use parking_lot::RwLock;
use pingora_error::{Error, ErrorType::*, OrErr, Result};
use pingora_pool::{ConnectionMeta, ConnectionPool};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tls::TlsConnector;
use tokio::runtime::Handle;
use tokio::sync::{oneshot, Mutex, Notify, OwnedMappedMutexGuard, OwnedMutexGuard};

#[derive(Clone, Debug)]
pub(crate) struct IdleConnection {
    connection: ConnectionMeta,
    idle_since: Instant,
}

impl IdleConnection {
    pub(crate) fn new(connection: ConnectionMeta) -> Self {
        Self {
            connection,
            idle_since: Instant::now(),
        }
    }

    fn elapsed(&self) -> Duration {
        self.idle_since.elapsed()
    }
}

/// Callback invoked when an idle upstream connection leaves the keep-alive pool
/// without being reused.
pub type PoolCallback = Arc<dyn Fn(Duration) + Send + Sync>;

/// The options to configure a [TransportConnector]
#[derive(Clone)]
pub struct ConnectorOptions {
    /// Path to the CA file used to validate server certs.
    ///
    /// If `None`, the CA in the [default](https://www.openssl.org/docs/manmaster/man3/SSL_CTX_set_default_verify_paths.html)
    /// locations will be loaded
    pub ca_file: Option<String>,
    /// The maximum number of unique s2n configs to cache. Creating a new s2n config is an
    /// expensive operation, so we cache and re-use config objects with identical configurations.
    /// Defaults to a cache size of 10. A value of 0 disables the cache.
    ///
    /// WARNING: Disabling the s2n config cache can result in poor performance
    #[cfg(feature = "s2n")]
    pub s2n_config_cache_size: Option<usize>,
    /// The default client cert and key to use for mTLS
    ///
    /// Each individual connection can use their own cert key to override this.
    pub cert_key_file: Option<(String, String)>,
    /// When enabled allows TLS keys to be written to a file specified by the SSLKEYLOG
    /// env variable. This can be used by tools like Wireshark to decrypt traffic
    /// for debugging purposes.
    pub debug_ssl_keylog: bool,
    /// Effective global cap for the keepalive pool. Derived from
    /// `server_conf.upstream_keepalive_pool_size * server_conf.threads`
    /// in [`Self::from_server_conf`] so that operator-facing config keeps
    /// its per-worker meaning even though the pool itself now uses a single
    /// global LRU.
    pub keepalive_pool_size: usize,
    /// Configuration for parsing HTTP/1 response heads.
    ///
    /// By default, at most 256 fields are accepted and obsolete response syntax is rejected.
    /// The field-count limit does not replace Pingora's byte-size limit for the complete
    /// response head.
    pub h1_response_parser_config: ResponseParserConfig,
    /// Optionally offload the connection establishment to dedicated thread pools
    ///
    /// TCP and TLS connection establishment can be CPU intensive. Sometimes such tasks can slow
    /// down the entire service, which causes timeouts which leads to more connections which
    /// snowballs the issue. Use this option to isolate these CPU intensive tasks from impacting
    /// other traffic.
    ///
    /// Syntax: (#pools, #thread in each pool)
    pub offload_threadpool: Option<(usize, usize)>,
    /// Bind to any of the given source IPv6 addresses
    pub bind_to_v4: Vec<SocketAddr>,
    /// Bind to any of the given source IPv4 addresses
    pub bind_to_v6: Vec<SocketAddr>,
    /// Optional callback for observing how long upstream connections stayed idle
    /// before leaving the keep-alive pool without reuse.
    pub keepalive_pool_callback: Option<PoolCallback>,
    /// Optional callback for observing connection admission, for peers that set
    /// [`PeerOptions::connect_admission`](crate::upstreams::peer::PeerOptions::connect_admission).
    pub admission_callback: Option<AdmissionCallback>,
    /// Admission state to share with other connectors, see [`SharedAdmission`]. `None` gives
    /// this connector its own.
    pub shared_admission: Option<SharedAdmission>,
}

impl ConnectorOptions {
    /// Derive the [ConnectorOptions] from a [ServerConf]
    pub fn from_server_conf(server_conf: &ServerConf) -> Self {
        // create SocketAddrs with port 0 for src addr bind

        let bind_to_v4 = server_conf
            .client_bind_to_ipv4
            .iter()
            .map(|v4| {
                let ip = v4.parse().unwrap();
                SocketAddr::new(ip, 0)
            })
            .collect();

        let bind_to_v6 = server_conf
            .client_bind_to_ipv6
            .iter()
            .map(|v6| {
                let ip = v6.parse().unwrap();
                SocketAddr::new(ip, 0)
            })
            .collect();
        ConnectorOptions {
            ca_file: server_conf.ca_file.clone(),
            cert_key_file: None, // TODO: use it
            #[cfg(feature = "s2n")]
            s2n_config_cache_size: server_conf.s2n_config_cache_size,
            debug_ssl_keylog: server_conf.upstream_debug_ssl_keylog,
            keepalive_pool_size: server_conf
                .upstream_keepalive_pool_size
                .saturating_mul(server_conf.threads.max(1)),
            h1_response_parser_config: ResponseParserConfig::default(),
            offload_threadpool: server_conf.upstream_connect_offload_threadpool(),
            bind_to_v4,
            bind_to_v6,
            keepalive_pool_callback: None,
            admission_callback: None,
            shared_admission: None,
        }
    }

    /// Create a new [ConnectorOptions] with the given keepalive pool size
    pub fn new(keepalive_pool_size: usize) -> Self {
        ConnectorOptions {
            ca_file: None,
            #[cfg(feature = "s2n")]
            s2n_config_cache_size: None,
            cert_key_file: None,
            debug_ssl_keylog: false,
            keepalive_pool_size,
            h1_response_parser_config: ResponseParserConfig::default(),
            offload_threadpool: None,
            bind_to_v4: vec![],
            bind_to_v6: vec![],
            keepalive_pool_callback: None,
            admission_callback: None,
            shared_admission: None,
        }
    }
}

#[cfg(test)]
mod response_parser_config_tests {
    use super::*;

    #[test]
    fn connector_options_use_strict_response_parser_defaults() {
        assert_eq!(
            ConnectorOptions::new(1).h1_response_parser_config,
            ResponseParserConfig::default()
        );
    }
}

/// A pooled connection. The stream is taken out of the `Option` when the connection is reused.
pub(crate) type PooledStream = Arc<Mutex<Option<Stream>>>;

/// [TransportConnector] provides APIs to connect to servers via TCP or TLS with connection reuse
pub struct TransportConnector {
    tls_ctx: tls::Connector,
    connection_pool: Arc<ConnectionPool<PooledStream>>,
    offload: Option<Arc<OffloadRuntime>>,
    bind_to_v4: Vec<SocketAddr>,
    bind_to_v6: Vec<SocketAddr>,
    preferred_http_version: Arc<PreferredHttpVersion>,
    /// Wrapped in `Arc` so external consumers (e.g. proxy services) can clone a reference
    /// for periodic metric reporting without needing access to the connector itself.
    unexpected_data_conn_count: Arc<AtomicU64>,
    /// Waiters and dials of peers that set
    /// [`PeerOptions::connect_admission`](crate::upstreams::peer::PeerOptions::connect_admission).
    admission: Arc<Admission>,
    /// A no-steal worker's first-level idle list, in front of `connection_pool`.
    local: Arc<LocalIdle>,
}

const DEFAULT_POOL_SIZE: usize = 128;

impl TransportConnector {
    /// Create a new [TransportConnector] with the given [ConnectorOptions]
    pub fn new(mut options: Option<ConnectorOptions>) -> Self {
        let pool_size = options
            .as_ref()
            .map_or(DEFAULT_POOL_SIZE, |c| c.keepalive_pool_size);
        // Take the offloading setting there because this layer has implement offloading,
        // so no need for stacks at lower layer to offload again.
        let offload = options.as_mut().and_then(|o| o.offload_threadpool.take());
        let bind_to_v4 = options
            .as_ref()
            .map_or_else(Vec::new, |o| o.bind_to_v4.clone());
        let bind_to_v6 = options
            .as_ref()
            .map_or_else(Vec::new, |o| o.bind_to_v6.clone());
        let keepalive_pool_callback = options
            .as_ref()
            .and_then(|o| o.keepalive_pool_callback.clone());
        let admission_callback = options.as_ref().and_then(|o| o.admission_callback.clone());
        let shared_admission = options.as_mut().and_then(|o| o.shared_admission.take());
        let tls_ctx = tls::Connector::new(options);
        let connection_pool = Arc::new(ConnectionPool::new(pool_size));
        let offload =
            offload.map(|v| Arc::new(OffloadRuntime::new("upstream connect offload", v.0, v.1)));
        let preferred_http_version = Arc::new(PreferredHttpVersion::new());
        let unexpected_data_conn_count = Arc::new(AtomicU64::new(0));
        let local = Arc::new(LocalIdle::new(
            pool_size,
            unexpected_data_conn_count.clone(),
        ));
        let admission = Arc::new(Admission::new(
            shared_admission,
            admission::DialContext {
                tls_ctx: tls_ctx.clone(),
                offload: offload.clone(),
                bind_to_v4: bind_to_v4.clone(),
                bind_to_v6: bind_to_v6.clone(),
                preferred_http_version: preferred_http_version.clone(),
            },
            connection_pool.clone(),
            unexpected_data_conn_count.clone(),
            keepalive_pool_callback,
            admission_callback,
        ));
        TransportConnector {
            tls_ctx,
            connection_pool,
            offload,
            bind_to_v4,
            bind_to_v6,
            preferred_http_version,
            unexpected_data_conn_count,
            admission,
            local,
        }
    }

    /// A connector that keeps no worker-local idle list.
    #[cfg(test)]
    fn shared_only(mut self) -> Self {
        self.local = Arc::new(LocalIdle::with_caps(
            0,
            0,
            self.unexpected_data_conn_count.clone(),
        ));
        self
    }

    /// Connect to the given server [Peer]
    ///
    /// No connection is reused, and [connection admission](admission) does not apply.
    pub async fn new_stream<P: Peer + Send + Sync + 'static>(&self, peer: &P) -> Result<Stream> {
        let rt = self
            .offload
            .as_ref()
            .map(|o| o.get_runtime(peer.reuse_hash()));
        let bind_to = l4::bind_to_random(peer, &self.bind_to_v4, &self.bind_to_v6);
        let alpn_override = self.preferred_http_version.get(peer);
        let stream = if let Some(rt) = rt {
            let peer = peer.clone();
            let tls_ctx = self.tls_ctx.clone();
            let offload_start = Instant::now();
            rt.spawn(async move {
                let offload_wait = offload_start.elapsed();
                do_connect(
                    &peer,
                    bind_to,
                    alpn_override,
                    &tls_ctx.ctx,
                    Some(offload_wait),
                )
                .await
            })
            .await
            .or_err(InternalError, "offload runtime failure")??
        } else {
            do_connect(peer, bind_to, alpn_override, &self.tls_ctx.ctx, None).await?
        };

        Ok(stream)
    }

    /// Try to find a reusable connection to the given server [Peer]
    pub async fn reused_stream<P: Peer + Send + Sync>(&self, peer: &P) -> Option<Stream> {
        if pingora_runtime::current_no_steal_worker_handle().is_some() {
            if let Some(stream) = self.local.take(peer) {
                return Some(stream);
            }
        }
        match self.connection_pool.get(&peer.reuse_hash()) {
            Some(s) => {
                debug!("find reusable stream, trying to acquire it");
                take_pooled(s, peer, &self.unexpected_data_conn_count).await
            }
            None => {
                debug!("No reusable connection found for {peer}");
                None
            }
        }
    }

    /// Return the [Stream] to the [TransportConnector] for connection reuse.
    ///
    /// Not all TCP/TLS connections can be reused. It is the caller's responsibility to make sure
    /// that protocol over the [Stream] supports connection reuse and the [Stream] itself is ready
    /// to be reused.
    ///
    /// A request waiting for a connection under the same `key` (see [connection
    /// admission](admission)) gets the [Stream] directly; otherwise it goes to the idle pool.
    ///
    /// If a [Stream] is dropped instead of being returned via this function. it will be closed.
    pub fn release_stream(
        &self,
        mut stream: Stream,
        key: u64, // usually peer.reuse_hash()
        idle_timeout: Option<Duration>,
    ) {
        if !test_reusable_stream(&mut stream, &self.unexpected_data_conn_count) {
            return;
        }
        let worker = pingora_runtime::current_no_steal_worker_handle();
        if worker.is_some() && !self.admission.has_queued() {
            // A no-steal worker keeps the stream for its own next request. A connector that
            // queues requests hands released streams to waiters of any worker, so it keeps
            // the shared pool.
            match self.local.put(stream, key, idle_timeout) {
                Ok(()) => return,
                Err(unplaced) => stream = unplaced,
            }
        }
        // A no-steal worker watches the connection on itself: `current_handle()` would pick a
        // random worker there, and the watch's wakes would cross threads.
        let runtime = worker.unwrap_or_else(pingora_runtime::current_handle);
        self.admission.release(&runtime, key, stream, idle_timeout);
    }

    /// Get a stream to the given server [Peer]
    ///
    /// This function will try to find a reusable [Stream] first. If there is none, a new connection
    /// will be made to the server, unless the peer sets
    /// [`PeerOptions::connect_admission`](crate::upstreams::peer::PeerOptions::connect_admission):
    /// then the request waits for a released or newly dialed connection, see [admission].
    ///
    /// The returned boolean will indicate whether the stream is reused.
    pub async fn get_stream<P: Peer + Send + Sync + 'static>(
        &self,
        peer: &P,
    ) -> Result<(Stream, bool)> {
        let reused_stream = self.reused_stream(peer).await;
        if let Some(s) = reused_stream {
            return Ok((s, true));
        }
        match peer
            .get_peer_options()
            .and_then(|o| o.connect_admission.as_ref())
        {
            None => {
                let s = self.new_stream(peer).await?;
                Ok((s, false))
            }
            Some(adm) => self.admission.wait(peer, adm).await,
        }
    }

    /// Tell the connector to always send h1 for ALPN for the given peer in the future.
    ///
    /// The preference applies to every peer with the same [`Peer::reuse_hash`]. An
    /// [`HttpPeer`](crate::upstreams::peer::HttpPeer) whose ALPN allows a different minimum HTTP
    /// version has a different reuse hash, so it keeps its own preference: preferring h1 for a
    /// peer that allows HTTP/1.1 leaves an HTTP/2-only peer on HTTP/2.
    pub fn prefer_h1(&self, peer: &impl Peer) {
        self.preferred_http_version.add(peer, 1);
    }

    /// Return the number of times a pooled connection was found to contain unexpected data
    /// from the server.
    pub fn unexpected_data_connection_count(&self) -> u64 {
        self.unexpected_data_conn_count.load(Ordering::Relaxed)
    }

    /// Return a shared reference to the unexpected data connection counter.
    ///
    /// This allows external consumers (e.g. proxy services) to clone the `Arc` and
    /// periodically read the counter for metric reporting without needing ongoing
    /// access to the connector.
    pub fn unexpected_data_connection_counter(&self) -> Arc<AtomicU64> {
        self.unexpected_data_conn_count.clone()
    }
}

// Perform the actual L4 and tls connection steps while respecting the peer's
// connection timeout if there is one
async fn do_connect<P: Peer + Send + Sync>(
    peer: &P,
    bind_to: Option<BindTo>,
    alpn_override: Option<ALPN>,
    tls_ctx: &TlsConnector,
    offload_wait_duration: Option<Duration>,
) -> Result<Stream> {
    // Create the future that does the connections, but don't evaluate it until
    // we decide if we need a timeout or not
    let connect_future =
        do_connect_inner(peer, bind_to, alpn_override, tls_ctx, offload_wait_duration);

    match peer.total_connection_timeout() {
        Some(t) => match pingora_timeout::timeout(t, connect_future).await {
            Ok(res) => res,
            Err(_) => Error::e_explain(
                ConnectTimedout,
                format!("connecting to server {peer}, total-connection timeout {t:?}"),
            ),
        },
        None => connect_future.await,
    }
}

// Perform the actual L4 and tls connection steps with no timeout
async fn do_connect_inner<P: Peer + Send + Sync>(
    peer: &P,
    bind_to: Option<BindTo>,
    alpn_override: Option<ALPN>,
    tls_ctx: &TlsConnector,
    offload_wait_duration: Option<Duration>,
) -> Result<Stream> {
    // The same steps as `connect_l4` and `connect_tls`, inline: calling them would make every
    // connect future larger.
    let l4_connect_start = Instant::now();
    let mut stream = l4_connect(peer, bind_to).await?;
    stream.set_establishment_timing(l4_connect_start.elapsed(), offload_wait_duration);
    if peer.tls() {
        // Capture the local address before the handshake consumes the stream, so a TLS failure
        // can still report the address we connected from.
        // Arc clone plus a copy of the small SocketAddr, negligible next to the handshake.
        let local_addr = stream
            .get_socket_digest()
            .and_then(|digest| digest.local_addr().and_then(|addr| addr.as_inet()).copied());
        let tls_stream = tls::connect(stream, peer, alpn_override, tls_ctx)
            .await
            .map_err(|e| attach_connect_local_addr(e, local_addr))?;
        Ok(Box::new(tls_stream))
    } else {
        Ok(Box::new(stream))
    }
}

/// Dial for [connection admission](admission): `connection_timeout`, or `handshake_timeout`
/// without it, bounds the TCP connect or custom L4 connect, `handshake_timeout` bounds the TLS
/// handshake, and `total_connection_timeout` does not apply.
async fn admission_dial<P: Peer + Send + Sync>(
    peer: &P,
    bind_to: Option<BindTo>,
    alpn_override: Option<ALPN>,
    tls_ctx: &TlsConnector,
    offload_wait_duration: Option<Duration>,
    handshake_timeout: Duration,
) -> Result<Stream> {
    // `connection_timeout` bounds only a plain TCP connect, so cap the others, and a TCP connect
    // without it, so that a dial cannot hold its admission slot indefinitely.
    let custom_l4 = peer
        .get_peer_options()
        .is_some_and(|o| o.custom_l4.is_some());
    let l4 = connect_l4(peer, bind_to, offload_wait_duration);
    let stream = match peer.connection_timeout() {
        Some(_) if !custom_l4 => l4.await?,
        timeout => {
            let cap = timeout.unwrap_or(handshake_timeout);
            match pingora_timeout::timeout(cap, l4).await {
                Ok(res) => res?,
                Err(_) => {
                    return Error::e_explain(
                        ConnectTimedout,
                        format!("connecting to server {peer}, admission dial timeout {cap:?}"),
                    )
                }
            }
        }
    };
    if !peer.tls() {
        return Ok(Box::new(stream));
    }
    // tls::connect bounds the handshake by `connection_timeout()`, so a copy of the peer carries
    // the handshake timeout there. Peers without mutable options get it applied on top instead,
    // and then the shorter of the two applies.
    let mut tls_peer = peer.clone();
    let carried = match tls_peer.get_mut_peer_options() {
        Some(options) => {
            options.connection_timeout = Some(handshake_timeout);
            true
        }
        None => false,
    };
    if carried {
        return connect_tls(stream, &tls_peer, alpn_override, tls_ctx).await;
    }
    match pingora_timeout::timeout(
        handshake_timeout,
        connect_tls(stream, peer, alpn_override, tls_ctx),
    )
    .await
    {
        Ok(res) => res,
        Err(_) => Error::e_explain(
            ConnectTimedout,
            format!("TLS handshake with server {peer}, handshake timeout {handshake_timeout:?}"),
        ),
    }
}

async fn connect_l4<P: Peer + Send + Sync>(
    peer: &P,
    bind_to: Option<BindTo>,
    offload_wait_duration: Option<Duration>,
) -> Result<L4Stream> {
    let l4_connect_start = Instant::now();
    let mut stream = l4_connect(peer, bind_to).await?;
    stream.set_establishment_timing(l4_connect_start.elapsed(), offload_wait_duration);
    Ok(stream)
}

async fn connect_tls<P: Peer + Send + Sync>(
    stream: L4Stream,
    peer: &P,
    alpn_override: Option<ALPN>,
    tls_ctx: &TlsConnector,
) -> Result<Stream> {
    // Capture the local address before the handshake consumes the stream, so a TLS failure
    // can still report the address we connected from.
    // Arc clone plus a copy of the small SocketAddr, negligible next to the handshake.
    let local_addr = stream
        .get_socket_digest()
        .and_then(|digest| digest.local_addr().and_then(|addr| addr.as_inet()).copied());
    let tls_stream = tls::connect(stream, peer, alpn_override, tls_ctx)
        .await
        .map_err(|e| attach_connect_local_addr(e, local_addr))?;
    Ok(Box::new(tls_stream))
}

/// Put a reusable `stream` into the idle `pool` and watch it on `runtime` until it is reused,
/// evicted, closed or idle for `idle_timeout`.
fn pool_stream(
    pool: &Arc<ConnectionPool<PooledStream>>,
    runtime: &Handle,
    stream: Stream,
    key: u64,
    idle_timeout: Option<Duration>,
    keepalive_pool_callback: &Option<PoolCallback>,
) {
    pool_put(pool, stream, key).spawn(runtime, idle_timeout, keepalive_pool_callback);
}

/// A connection just put into the idle pool, to watch until it is reused, evicted, closed or idle
/// for too long.
struct IdleWatch {
    pool: Arc<ConnectionPool<PooledStream>>,
    locked_stream: OwnedMappedMutexGuard<Option<Stream>, Stream>,
    idle_meta: IdleConnection,
    notify_close: Arc<Notify>,
    watch_use: oneshot::Receiver<bool>,
}

/// Put a reusable `stream` into the idle `pool`. Spawn the returned watch right away.
fn pool_put(pool: &Arc<ConnectionPool<PooledStream>>, stream: Stream, key: u64) -> IdleWatch {
    let id = stream.id();
    let meta = ConnectionMeta::new(key, id);
    debug!("Try to keepalive client session");
    let pooled = Arc::new(Mutex::new(None));
    let locked_stream = OwnedMutexGuard::map(
        pooled
            .clone()
            .try_lock_owned()
            .expect("newly created mutex must be unlocked"),
        |slot| slot.insert(stream),
    );
    let (notify_close, watch_use) = pool.put(&meta, pooled);
    IdleWatch {
        pool: pool.clone(),
        locked_stream,
        idle_meta: IdleConnection::new(meta),
        notify_close,
        watch_use,
    }
}

impl IdleWatch {
    /// Watches the connection on `runtime`.
    fn spawn(
        self,
        runtime: &Handle,
        idle_timeout: Option<Duration>,
        keepalive_pool_callback: &Option<PoolCallback>,
    ) {
        let keepalive_pool_callback = keepalive_pool_callback.clone();
        runtime.spawn(async move {
            let IdleWatch {
                pool,
                locked_stream,
                idle_meta,
                notify_close,
                watch_use,
            } = self;
            #[cfg(test)]
            idle_watch_hook::record(idle_meta.connection.key);
            if pool
                .idle_poll(
                    locked_stream,
                    &idle_meta.connection,
                    idle_timeout,
                    notify_close,
                    watch_use,
                )
                .await
            {
                if let Some(callback) = keepalive_pool_callback {
                    callback(idle_meta.elapsed());
                }
            }
        });
    }
}

/// Records which thread a connection's idle watch starts on.
#[cfg(test)]
mod idle_watch_hook {
    use std::sync::Mutex;
    use std::thread::ThreadId;

    static STARTS: Mutex<Vec<(u64, ThreadId)>> = Mutex::new(Vec::new());

    pub(super) fn record(key: u64) {
        STARTS
            .lock()
            .unwrap()
            .push((key, std::thread::current().id()));
    }

    pub(super) fn thread_of(key: u64) -> Option<ThreadId> {
        STARTS
            .lock()
            .unwrap()
            .iter()
            .find(|(k, _)| *k == key)
            .map(|(_, t)| *t)
    }
}

/// Take the stream out of a connection that [ConnectionPool::get] returned, if it is still
/// usable for `peer`.
async fn take_pooled<P: Peer + Send + Sync>(
    pooled: PooledStream,
    peer: &P,
    unexpected_data_conn_count: &AtomicU64,
) -> Option<Stream> {
    // Wait for the idle poll to release the stream, then move it out under the lock.
    // The idle poll's guard keeps its own `Arc` for a moment after unlocking, so
    // `Arc::try_unwrap` here could still see a second owner.
    let stream = pooled.lock().await.take();
    match stream {
        Some(mut stream) => {
            // test_reusable_stream: we assume server would never actively send data
            // first on an idle stream.
            (stream_matches_peer(&stream, peer)
                && test_reusable_stream(&mut stream, unexpected_data_conn_count))
            .then_some(stream)
        }
        None => {
            // Unreachable: `pool.get()` hands each pooled entry to exactly one caller,
            // and only this function takes the stream out of the slot.
            error!("reusable stream was already taken");
            None
        }
    }
}

/// Whether `stream` is connected to the address of `peer`.
///
/// The address recorded at connect time answers without a syscall, when the peer can judge it.
/// A stream with none (for example a proxy tunnel), or a peer that cannot, falls back to
/// `getpeername`.
fn stream_matches_peer<P: Peer>(stream: &Stream, peer: &P) -> bool {
    if let Some(digest) = stream.get_socket_digest() {
        if let Some(connected) = digest.peer_addr.get().and_then(|addr| addr.as_ref()) {
            if let Some(matches) = peer.matches_addr(connected) {
                return matches;
            }
        }
    }
    #[cfg(unix)]
    {
        peer.matches_fd(stream.id())
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::{AsRawSocket, RawSocket};
        struct WrappedRawSocket(RawSocket);
        impl AsRawSocket for WrappedRawSocket {
            fn as_raw_socket(&self) -> RawSocket {
                self.0
            }
        }
        peer.matches_sock(WrappedRawSocket(stream.id() as RawSocket))
    }
}

struct PreferredHttpVersion {
    // TODO: shard to avoid the global lock
    versions: RwLock<HashMap<u64, u8>>, // <hash of peer, version>
}

// TODO: limit the size of this

impl PreferredHttpVersion {
    pub fn new() -> Self {
        PreferredHttpVersion {
            versions: RwLock::default(),
        }
    }

    pub fn add(&self, peer: &impl Peer, version: u8) {
        let key = peer.reuse_hash();
        let mut v = self.versions.write();
        v.insert(key, version);
    }

    pub fn get(&self, peer: &impl Peer) -> Option<ALPN> {
        let key = peer.reuse_hash();
        let v = self.versions.read();
        v.get(&key)
            .copied()
            .map(|v| if v == 1 { ALPN::H1 } else { ALPN::H2H1 })
    }
}

use futures::future::FutureExt;
use tokio::io::AsyncReadExt;

/// Test whether a stream is already closed or not reusable (server sent unexpected data)
fn test_reusable_stream(stream: &mut Stream, unexpected_data_conn_count: &AtomicU64) -> bool {
    let mut buf = [0; 1];
    // tokio::task::unconstrained because now_or_never may yield None when the future is ready
    let result = tokio::task::unconstrained(stream.read(&mut buf[..])).now_or_never();
    if let Some(data_result) = result {
        match data_result {
            Ok(n) => {
                if n == 0 {
                    debug!("Idle connection is closed");
                } else {
                    warn!("Unexpected data read in idle connection");
                    unexpected_data_conn_count.fetch_add(1, Ordering::Relaxed);
                }
            }
            Err(e) => {
                debug!("Idle connection is broken: {e:?}");
            }
        }
        false
    } else {
        true
    }
}

/// Test utilities for creating mock acceptors.
#[cfg(all(test, unix))]
pub(crate) mod test_utils {
    use tokio::io::AsyncWriteExt;
    use tokio::net::UnixListener;

    /// Generates a unique socket path for testing to avoid conflicts when running in parallel
    pub fn unique_uds_path(test_name: &str) -> String {
        format!(
            "/tmp/test_{test_name}_{:?}_{}.sock",
            std::thread::current().id(),
            std::process::id()
        )
    }

    /// A mock UDS server that accepts one connection, sends data, and waits for shutdown signal
    ///
    /// Returns: (ready_rx, shutdown_tx, server_handle)
    /// - ready_rx: Wait on this to know when server is ready to accept connections
    /// - shutdown_tx: Send on this to tell server to shut down
    /// - server_handle: Join handle for the server task
    pub fn spawn_mock_uds_server(
        socket_path: String,
        response: &'static [u8],
    ) -> (
        tokio::sync::oneshot::Receiver<()>,
        tokio::sync::oneshot::Sender<()>,
        tokio::task::JoinHandle<()>,
    ) {
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();

        let server_handle = tokio::spawn(async move {
            let _ = std::fs::remove_file(&socket_path);
            let listener = UnixListener::bind(&socket_path).unwrap();
            // Signal that the server is ready to accept connections
            let _ = ready_tx.send(());

            if let Ok((mut stream, _addr)) = listener.accept().await {
                let _ = stream.write_all(response).await;
                // Keep the connection open until the test tells us to shutdown
                let _ = shutdown_rx.await;
            }
            let _ = std::fs::remove_file(&socket_path);
        });

        (ready_rx, shutdown_tx, server_handle)
    }

    /// A mock UDS server that immediately closes connections (for testing error handling)
    ///
    /// Returns: (ready_rx, shutdown_tx, server_handle)
    pub fn spawn_mock_uds_server_close_immediate(
        socket_path: String,
    ) -> (
        tokio::sync::oneshot::Receiver<()>,
        tokio::sync::oneshot::Sender<()>,
        tokio::task::JoinHandle<()>,
    ) {
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();

        let server_handle = tokio::spawn(async move {
            let _ = std::fs::remove_file(&socket_path);
            let listener = UnixListener::bind(&socket_path).unwrap();
            // Signal that the server is ready to accept connections
            let _ = ready_tx.send(());

            if let Ok((mut stream, _addr)) = listener.accept().await {
                let _ = stream.shutdown().await;
                // Wait for shutdown signal before cleaning up
                let _ = shutdown_rx.await;
            }
            let _ = std::fs::remove_file(&socket_path);
        });

        (ready_rx, shutdown_tx, server_handle)
    }
}

#[cfg(test)]
#[cfg(feature = "any_tls")]
mod tests {
    use std::time::Duration;

    use pingora_error::ErrorType;
    use tls::Connector;

    use super::*;
    use crate::upstreams::peer::BasicPeer;

    #[tokio::test]
    async fn test_connect() {
        let connector = TransportConnector::new(None);
        let peer = BasicPeer::new("1.1.1.1:80");
        // make a new connection to 1.1.1.1
        let stream = connector.new_stream(&peer).await.unwrap();
        let timing = stream.get_timing_digest();
        assert_eq!(timing.len(), 1);
        let l4_timing = timing[0].as_ref().unwrap();
        assert!(l4_timing.establishment_duration.is_some());
        assert!(l4_timing.offload_wait_duration.is_none());
        connector.release_stream(stream, peer.reuse_hash(), None);

        let (_, reused) = connector.get_stream(&peer).await.unwrap();
        assert!(reused);
    }

    #[tokio::test]
    async fn test_connect_with_offload_timing() {
        let mut conf = ConnectorOptions::new(1);
        conf.offload_threadpool = Some((1, 1));
        let connector = TransportConnector::new(Some(conf));
        let peer = BasicPeer::new("1.1.1.1:80");

        let stream = connector.new_stream(&peer).await.unwrap();
        let timing = stream.get_timing_digest();
        let l4_timing = timing[0].as_ref().unwrap();
        assert!(l4_timing.establishment_duration.is_some());
        assert!(l4_timing.offload_wait_duration.is_some());
    }

    #[tokio::test]
    async fn test_connect_tls() {
        let connector = TransportConnector::new(None);
        let mut peer = BasicPeer::new("1.1.1.1:443");
        // BasicPeer will use tls when SNI is set
        peer.sni = "one.one.one.one".to_string();
        // make a new connection to https://1.1.1.1
        let stream = connector.new_stream(&peer).await.unwrap();
        let timing = stream.get_timing_digest();
        assert_eq!(timing.len(), 2);
        let l4_timing = timing[0].as_ref().unwrap();
        assert!(l4_timing.establishment_duration.is_some());
        assert!(l4_timing.offload_wait_duration.is_none());
        let tls_timing = timing[1].as_ref().unwrap();
        assert!(tls_timing.establishment_duration.is_some());
        assert!(tls_timing.offload_wait_duration.is_none());
        connector.release_stream(stream, peer.reuse_hash(), None);

        let (_, reused) = connector.get_stream(&peer).await.unwrap();
        assert!(reused);
    }

    #[tokio::test(flavor = "multi_thread")]
    #[cfg(unix)]
    async fn test_connect_uds() {
        let socket_path = test_utils::unique_uds_path("transport_connector");
        let (ready_rx, shutdown_tx, server_handle) =
            test_utils::spawn_mock_uds_server(socket_path.clone(), b"it works!");

        // Wait for the server to be ready before connecting
        ready_rx.await.unwrap();

        // create a new service at /tmp
        let connector = TransportConnector::new(None);
        let peer = BasicPeer::new_uds(&socket_path).unwrap();
        // make a new connection to mock uds
        let mut stream = connector.new_stream(&peer).await.unwrap();
        let mut buf = [0; 9];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"it works!");

        // Test connection reuse by releasing and getting the stream back
        connector.release_stream(stream, peer.reuse_hash(), None);
        let (stream, reused) = connector.get_stream(&peer).await.unwrap();
        assert!(reused);

        // Clean up: drop the stream, tell server to shutdown, and wait for it
        drop(stream);
        let _ = shutdown_tx.send(());
        server_handle.await.unwrap();
    }

    /// Wakes the test when the idle watcher's unlock wakes the pickup, then blocks the
    /// watcher's thread until the test has polled the pickup again.
    struct StallingWaker {
        woken: std::sync::mpsc::SyncSender<()>,
        resume: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
    }

    impl std::task::Wake for StallingWaker {
        fn wake(self: Arc<Self>) {
            self.wake_by_ref();
        }

        fn wake_by_ref(self: &Arc<Self>) {
            let _ = self.woken.send(());
            let _ = self.resume.lock().unwrap().recv();
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_reuse_stream_while_idle_watcher_is_unlocking() {
        use std::future::Future;
        use std::task::{Context, Poll, Waker};

        // An upstream that accepts connections and never writes to them, so a pooled
        // connection always stays reusable.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer = BasicPeer::new(&listener.local_addr().unwrap().to_string());
        tokio::spawn(async move {
            let mut accepted = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                accepted.push(stream);
            }
        });

        let connector = TransportConnector::new(None);
        let mut stream = connector.new_stream(&peer).await.unwrap();
        for _ in 0..100 {
            connector.release_stream(stream, peer.reuse_hash(), None);

            let (woken_tx, woken_rx) = std::sync::mpsc::sync_channel(1);
            let (resume_tx, resume_rx) = std::sync::mpsc::channel();
            let waker = Waker::from(Arc::new(StallingWaker {
                woken: woken_tx,
                resume: std::sync::Mutex::new(resume_rx),
            }));
            let mut cx = Context::from_waker(&waker);
            // Unconstrained, so tokio's coop budget never calls the stalling waker on this thread.
            let mut pickup =
                std::pin::pin!(tokio::task::unconstrained(connector.reused_stream(&peer)));

            // The idle watcher almost always still holds the lock when the pickup first asks
            // for it. When it let go first there is no unlock to poll inside, so try again.
            if let Poll::Ready(reused) = pickup.as_mut().poll(&mut cx) {
                stream = reused.expect("healthy pooled connection was dropped");
                continue;
            }
            woken_rx
                .recv_timeout(Duration::from_secs(5))
                .expect("idle watcher should unlock the stream");
            // The watcher's thread is now stalled inside its unlock: the lock is free, but the
            // watcher has not yet dropped its own handle to the stream.
            let reused = pickup.as_mut().poll(&mut cx);
            resume_tx.send(()).unwrap();
            assert!(
                matches!(reused, Poll::Ready(Some(_))),
                "healthy pooled connection was dropped"
            );
            return;
        }
        panic!("the idle watcher never held the lock when the pickup asked for it");
    }

    // 192.0.2.1 is TEST-NET-1 (RFC 5737) — SYN packets are silently
    // dropped on Linux, producing ConnectTimedout. On macOS the kernel
    // may instead return ENETUNREACH (ConnectNoRoute).
    const BLACKHOLE: &str = "192.0.2.1:79";

    async fn do_test_conn_timeout(conf: Option<ConnectorOptions>) {
        let connector = TransportConnector::new(conf);
        let mut peer = BasicPeer::new(BLACKHOLE);
        peer.options.connection_timeout = Some(Duration::from_millis(1));
        let Err(e) = connector.new_stream(&peer).await else {
            panic!("should throw an error");
        };
        assert!(
            e.etype() == &ConnectTimedout || e.etype() == &ConnectNoRoute,
            "unexpected error type: {:?}",
            e.etype()
        );
    }

    #[tokio::test]
    async fn test_conn_timeout() {
        do_test_conn_timeout(None).await;
    }

    #[tokio::test]
    async fn test_conn_timeout_with_offload() {
        let mut conf = ConnectorOptions::new(8);
        conf.offload_threadpool = Some((2, 2));
        do_test_conn_timeout(Some(conf)).await;
    }

    #[tokio::test]
    async fn test_connector_bind_to() {
        // connect to remote while bind to localhost will fail
        let peer = BasicPeer::new("240.0.0.1:80");
        let mut conf = ConnectorOptions::new(1);
        conf.bind_to_v4.push("127.0.0.1:0".parse().unwrap());
        let connector = TransportConnector::new(Some(conf));

        let stream = connector.new_stream(&peer).await;
        let error = stream.unwrap_err();
        // The exact error varies by platform: Linux may return ConnectError,
        // some systems time out (ConnectTimedout), and macOS/others may
        // return ConnectNoRoute (ENETUNREACH) for unreachable addresses.
        assert!(
            error.etype() == &ConnectError
                || error.etype() == &ConnectTimedout
                || error.etype() == &ConnectNoRoute,
            "unexpected error type: {:?}",
            error.etype()
        )
    }

    /// Helper function for testing error handling in the `do_connect` function.
    /// This assumes that the connection will fail on the peer and returns
    /// the decomposed error type and message.
    async fn get_do_connect_failure_with_peer(peer: &BasicPeer) -> (ErrorType, String) {
        let tls_connector = Connector::new(None);
        let stream = do_connect(peer, None, None, &tls_connector.ctx, None).await;
        match stream {
            Ok(_) => panic!("should throw an error"),
            Err(e) => (
                e.etype().clone(),
                e.context
                    .as_ref()
                    .map(|ctx| ctx.as_str().to_owned())
                    .unwrap_or_default(),
            ),
        }
    }

    #[tokio::test]
    async fn test_do_connect_with_total_timeout() {
        let mut peer = BasicPeer::new(BLACKHOLE);
        peer.options.total_connection_timeout = Some(Duration::from_millis(1));
        let (etype, context) = get_do_connect_failure_with_peer(&peer).await;
        assert!(
            etype == ConnectTimedout || etype == ConnectNoRoute,
            "unexpected error type: {etype:?}"
        );
        if etype == ConnectTimedout {
            assert!(context.contains("total-connection timeout"));
        }
    }

    #[tokio::test]
    async fn test_tls_connect_timeout_supersedes_total() {
        let mut peer = BasicPeer::new(BLACKHOLE);
        peer.options.total_connection_timeout = Some(Duration::from_millis(10));
        peer.options.connection_timeout = Some(Duration::from_millis(1));
        let (etype, context) = get_do_connect_failure_with_peer(&peer).await;
        assert!(
            etype == ConnectTimedout || etype == ConnectNoRoute,
            "unexpected error type: {etype:?}"
        );
        if etype == ConnectTimedout {
            assert!(!context.contains("total-connection timeout"));
        }
    }

    #[tokio::test]
    async fn test_do_connect_without_total_timeout() {
        let peer = BasicPeer::new(BLACKHOLE);
        let (etype, context) = get_do_connect_failure_with_peer(&peer).await;
        assert!(etype != ConnectTimedout || !context.contains("total-connection timeout"));
    }

    #[tokio::test]
    async fn test_tls_handshake_failure_records_local_addr() {
        use crate::connectors::l4::ConnectErrorExt;

        // A plaintext listener that closes each connection immediately, so the TLS handshake fails
        // after the TCP connection is established.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                drop(stream);
            }
        });

        // Non-empty SNI makes BasicPeer request TLS against the plaintext listener.
        let mut peer = BasicPeer::new(&server_addr.to_string());
        peer.sni = "openrusty.org".to_string();
        // Safety net so the test fails fast rather than hanging if a platform does not surface the
        // handshake failure immediately; a handshake timeout still exercises the same code path.
        peer.options.connection_timeout = Some(Duration::from_secs(5));

        let tls_connector = Connector::new(None);
        let err = do_connect(&peer, None, None, &tls_connector.ctx, None)
            .await
            .unwrap_err();

        let local_addr = err
            .connect_local_addr()
            .expect("TLS handshake failure should retain the assigned local address");
        assert_ne!(local_addr.port(), 0);
    }

    #[tokio::test]
    async fn test_unexpected_data_connection_count_increments() {
        // Create a duplex stream where we control both ends
        let (mut server, client) = tokio::io::duplex(64);

        let counter = AtomicU64::new(0);
        let mut stream: Stream = Box::new(client);

        // With no data available, the stream should be considered reusable
        assert!(test_reusable_stream(&mut stream, &counter));
        assert_eq!(counter.load(Ordering::Relaxed), 0);

        // Write unexpected data from the server side
        use tokio::io::AsyncWriteExt;
        server.write_all(b"unexpected").await.unwrap();

        // Give the data a moment to be buffered
        tokio::task::yield_now().await;

        // Now test_reusable_stream should detect the unexpected data
        assert!(!test_reusable_stream(&mut stream, &counter));
        assert_eq!(
            counter.load(Ordering::Relaxed),
            1,
            "unexpected_data_connection_count should have incremented"
        );
    }

    #[test]
    fn test_preferred_http_version_does_not_apply_to_h2_only_peer() {
        use crate::upstreams::peer::HttpPeer;

        let mut h2_or_h1 = HttpPeer::new(("127.0.0.1", 443), true, "example.com".into()).unwrap();
        h2_or_h1.options.set_http_version(2, 1);
        let mut h2_only = h2_or_h1.clone();
        h2_only.options.set_http_version(2, 2);

        let preferred = PreferredHttpVersion::new();
        preferred.add(&h2_or_h1, 1);
        assert_eq!(preferred.get(&h2_or_h1), Some(ALPN::H1));
        assert_eq!(preferred.get(&h2_only), None);

        preferred.add(&h2_only, 1);
        assert_eq!(preferred.get(&h2_only), Some(ALPN::H1));
    }
}

/// Behaviour of the HTTP/1 idle pool as seen through [TransportConnector], on loopback only.
/// Not gated on a TLS feature so that the plain `connectors::` test run executes it.
#[cfg(all(test, unix))]
mod pool_baseline_tests {
    use std::collections::HashSet;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex as StdMutex};
    use std::time::{Duration, Instant};

    use pingora_error::Result;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::time::{sleep, timeout};

    use super::*;
    use crate::upstreams::peer::{BasicPeer, Peer};

    const IDLE: Duration = Duration::from_millis(200);
    const SLACK: Duration = Duration::from_millis(1500);
    // time for the watcher of a parked stream to notice an event
    const SETTLE: Duration = Duration::from_millis(300);

    async fn loopback_origin() -> (TcpListener, BasicPeer) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer = BasicPeer::new(&listener.local_addr().unwrap().to_string());
        (listener, peer)
    }

    async fn is_eof(origin: &mut TcpStream, wait: Duration) -> bool {
        let mut buf = [0u8; 1];
        matches!(timeout(wait, origin.read(&mut buf)).await, Ok(Ok(0)))
    }

    #[tokio::test]
    async fn idle_stream_is_closed_after_idle_timeout() {
        let (listener, peer) = loopback_origin().await;
        let connector = TransportConnector::new(None);
        let stream = connector.new_stream(&peer).await.unwrap();
        let (mut origin, _) = listener.accept().await.unwrap();

        let start = Instant::now();
        connector.release_stream(stream, peer.reuse_hash(), Some(IDLE));
        assert!(
            is_eof(&mut origin, IDLE + SLACK).await,
            "origin saw no EOF within the idle timeout plus slack"
        );
        assert!(
            start.elapsed() >= IDLE / 2,
            "closed before the idle timeout"
        );
        assert!(connector.reused_stream(&peer).await.is_none());
    }

    #[tokio::test]
    async fn closed_upstream_is_not_reused() {
        let (listener, peer) = loopback_origin().await;
        let connector = TransportConnector::new(None);
        let stream = connector.new_stream(&peer).await.unwrap();
        let (origin, _) = listener.accept().await.unwrap();

        connector.release_stream(stream, peer.reuse_hash(), None);
        drop(origin);
        sleep(SETTLE).await;
        assert!(connector.reused_stream(&peer).await.is_none());
    }

    #[tokio::test]
    async fn half_closed_upstream_is_not_reused() {
        let (listener, peer) = loopback_origin().await;
        let connector = TransportConnector::new(None);
        let stream = connector.new_stream(&peer).await.unwrap();
        let (mut origin, _) = listener.accept().await.unwrap();

        connector.release_stream(stream, peer.reuse_hash(), None);
        origin.shutdown().await.unwrap(); // FIN, the socket itself stays open
        sleep(SETTLE).await;
        assert!(connector.reused_stream(&peer).await.is_none());
        drop(origin);
    }

    fn counting_callback() -> (Arc<AtomicUsize>, PoolCallback) {
        let count = Arc::new(AtomicUsize::new(0));
        let c = count.clone();
        let cb: PoolCallback = Arc::new(move |_| {
            c.fetch_add(1, Ordering::SeqCst);
        });
        (count, cb)
    }

    #[tokio::test]
    async fn pool_size_cap_evicts_oldest_and_calls_callback_once() {
        let (listener, peer) = loopback_origin().await;
        let (count, cb) = counting_callback();
        let mut opts = ConnectorOptions::new(2);
        opts.keepalive_pool_callback = Some(cb);
        let connector = TransportConnector::new(Some(opts));

        let mut origins = Vec::new();
        let mut ids = Vec::new();
        for _ in 0..3 {
            let stream = connector.new_stream(&peer).await.unwrap();
            origins.push(listener.accept().await.unwrap().0);
            ids.push(stream.id());
            connector.release_stream(stream, peer.reuse_hash(), None);
        }
        sleep(SETTLE).await;

        assert_eq!(
            count.load(Ordering::SeqCst),
            1,
            "one eviction, one callback"
        );
        assert!(
            is_eof(&mut origins[0], SLACK).await,
            "oldest was not closed"
        );
        assert!(!is_eof(&mut origins[1], Duration::from_millis(100)).await);
        assert!(!is_eof(&mut origins[2], Duration::from_millis(100)).await);

        let a = connector
            .reused_stream(&peer)
            .await
            .expect("first survivor");
        let b = connector
            .reused_stream(&peer)
            .await
            .expect("second survivor");
        assert!(connector.reused_stream(&peer).await.is_none());
        let got: HashSet<_> = [a.id(), b.id()].into();
        assert_eq!(got, HashSet::from([ids[1], ids[2]]));
        sleep(SETTLE).await;
        assert_eq!(count.load(Ordering::SeqCst), 1, "reuse must not call back");
    }

    #[tokio::test]
    async fn callback_not_called_on_reuse_timeout_or_close() {
        let (listener, peer) = loopback_origin().await;
        let (count, cb) = counting_callback();
        let mut opts = ConnectorOptions::new(16);
        opts.keepalive_pool_callback = Some(cb);
        let connector = TransportConnector::new(Some(opts));

        // closed by the origin
        let s = connector.new_stream(&peer).await.unwrap();
        let (origin, _) = listener.accept().await.unwrap();
        connector.release_stream(s, peer.reuse_hash(), None);
        drop(origin);
        sleep(SETTLE).await;

        // closed by the idle timeout
        let s = connector.new_stream(&peer).await.unwrap();
        let (mut origin, _) = listener.accept().await.unwrap();
        connector.release_stream(s, peer.reuse_hash(), Some(IDLE));
        assert!(is_eof(&mut origin, IDLE + SLACK).await);

        // picked up again
        let s = connector.new_stream(&peer).await.unwrap();
        let (_origin, _) = listener.accept().await.unwrap();
        connector.release_stream(s, peer.reuse_hash(), None);
        assert!(connector.reused_stream(&peer).await.is_some());

        sleep(SETTLE).await;
        assert_eq!(count.load(Ordering::SeqCst), 0);
    }

    // Set to true to see the exclusivity check fail.
    const SWAP_REPLIES: bool = false;

    async fn echo_server(listener: TcpListener) {
        // with SWAP_REPLIES each reply is the previous request's line
        let delayed: Arc<StdMutex<Option<Vec<u8>>>> = Arc::new(StdMutex::new(None));
        loop {
            let Ok((mut conn, _)) = listener.accept().await else {
                return;
            };
            let delayed = delayed.clone();
            tokio::spawn(async move {
                let mut line = Vec::new();
                let mut b = [0u8; 1];
                loop {
                    match conn.read(&mut b).await {
                        Ok(1) => {}
                        _ => return,
                    }
                    line.push(b[0]);
                    if b[0] == b'\n' {
                        let reply = if SWAP_REPLIES {
                            delayed
                                .lock()
                                .unwrap()
                                .replace(line.clone())
                                .unwrap_or(line.clone())
                        } else {
                            line.clone()
                        };
                        if conn.write_all(&reply).await.is_err() {
                            return;
                        }
                        line.clear();
                    }
                }
            });
        }
    }

    async fn roundtrip(
        connector: &TransportConnector,
        peer: &BasicPeer,
        nonce: &str,
    ) -> Result<()> {
        let (mut stream, _reused) = connector.get_stream(peer).await?;
        let msg = format!("{nonce}\n");
        stream.write_all(msg.as_bytes()).await.unwrap();
        stream.flush().await.unwrap();
        let mut got = vec![0u8; msg.len()];
        timeout(Duration::from_secs(5), stream.read_exact(&mut got))
            .await
            .expect("no reply")
            .unwrap();
        assert_eq!(
            String::from_utf8_lossy(&got),
            msg,
            "got another task's reply"
        );
        connector.release_stream(stream, peer.reuse_hash(), Some(Duration::from_secs(5)));
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_release_and_reuse_keeps_streams_exclusive() {
        let (listener, peer) = loopback_origin().await;
        tokio::spawn(echo_server(listener));
        let connector = Arc::new(TransportConnector::new(None));
        let peer = Arc::new(peer);

        let tasks: Vec<_> = (0..4)
            .map(|w| {
                let connector = connector.clone();
                let peer = peer.clone();
                tokio::spawn(async move {
                    for i in 0..500 {
                        roundtrip(&connector, &peer, &format!("w{w}-i{i}"))
                            .await
                            .unwrap();
                    }
                })
            })
            .collect();
        for t in tasks {
            t.await.unwrap();
        }
    }

    #[test]
    fn idle_streams_close_when_runtime_shuts_down() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let peer = BasicPeer::new(&listener.local_addr().unwrap().to_string());
        let origin = std::thread::spawn(move || {
            use std::io::Read;
            let (mut conn, _) = listener.accept().unwrap();
            conn.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut b = [0u8; 1];
            matches!(conn.read(&mut b), Ok(0))
        });

        let connector = rt.block_on(async {
            let connector = TransportConnector::new(None);
            let stream = connector.new_stream(&peer).await.unwrap();
            connector.release_stream(stream, peer.reuse_hash(), None);
            connector
        });
        rt.shutdown_timeout(Duration::from_secs(2));
        drop(connector);
        assert!(origin.join().unwrap(), "origin saw no EOF after shutdown");
    }
}

#[cfg(all(test, unix))]
mod pool_peer_check_tests {
    use std::time::Duration;

    use tokio::net::{TcpListener, TcpStream};

    use super::*;
    use crate::protocols::getpeername_calls;
    use crate::upstreams::peer::{BasicPeer, Peer};

    const SETTLE: Duration = Duration::from_millis(100);

    async fn origin() -> (TcpListener, BasicPeer) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer = BasicPeer::new(&listener.local_addr().unwrap().to_string());
        (listener, peer)
    }

    /// Waits, bounded, until a stream released under `key` is in the pool, and takes it out.
    async fn wait_pooled(connector: &TransportConnector, key: u64) -> PooledStream {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(pooled) = connector.connection_pool.get(&key) {
                return pooled;
            }
            assert!(
                Instant::now() < deadline,
                "the stream never reached the pool"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    #[tokio::test]
    async fn same_key_other_address_is_refused() {
        let (listener_a, peer_a) = origin().await;
        let (_listener_b, peer_b) = origin().await;
        let connector = TransportConnector::new(None);
        let stream = connector.new_stream(&peer_a).await.unwrap();
        let _accepted = listener_a.accept().await.unwrap();

        // Pooled under the key of B although it is connected to A: a key collision.
        connector.release_stream(stream, peer_b.reuse_hash(), None);
        let pooled = wait_pooled(&connector, peer_b.reuse_hash()).await;
        let taken = take_pooled(pooled, &peer_b, &connector.unexpected_data_conn_count).await;
        assert!(taken.is_none());
    }

    #[tokio::test]
    async fn matching_reuse_makes_no_getpeername_call() {
        let (listener, peer) = origin().await;
        let connector = TransportConnector::new(None);
        let stream = connector.new_stream(&peer).await.unwrap();
        let _accepted = listener.accept().await.unwrap();

        connector.release_stream(stream, peer.reuse_hash(), None);
        tokio::time::sleep(SETTLE).await;
        let before = getpeername_calls::get();
        assert!(connector.reused_stream(&peer).await.is_some());
        assert_eq!(getpeername_calls::get(), before);
    }

    #[tokio::test]
    async fn stream_without_cached_address_falls_back_to_the_syscall() {
        let (listener_a, peer_a) = origin().await;
        let (_listener_b, peer_b) = origin().await;
        let connector = TransportConnector::new(None);
        let raw = TcpStream::connect(peer_a.address().as_inet().unwrap())
            .await
            .unwrap();
        let _accepted = listener_a.accept().await.unwrap();
        let stream: Stream = Box::new(L4Stream::from(raw));
        assert!(stream.get_socket_digest().is_none());

        connector.release_stream(stream, peer_a.reuse_hash(), None);
        tokio::time::sleep(SETTLE).await;
        let before = getpeername_calls::get();
        let reused = connector.reused_stream(&peer_a).await;
        assert_eq!(getpeername_calls::get(), before + 1);
        let stream = reused.expect("a matching stream without a cached address is reused");

        // The syscall also still refuses another address under the same key.
        connector.release_stream(stream, peer_b.reuse_hash(), None);
        let pooled = wait_pooled(&connector, peer_b.reuse_hash()).await;
        let taken = take_pooled(pooled, &peer_b, &connector.unexpected_data_conn_count).await;
        assert!(taken.is_none());
    }
}

#[cfg(test)]
mod idle_watch_tests {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Duration, Instant};

    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;
    use tokio::time::timeout;

    use super::*;
    use crate::upstreams::peer::{BasicPeer, Peer};

    static NEXT_KEY: AtomicU64 = AtomicU64::new(0x1d1e_0000);

    async fn origin() -> (TcpListener, BasicPeer) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer = BasicPeer::new(&listener.local_addr().unwrap().to_string());
        (listener, peer)
    }

    #[test]
    fn watch_runs_on_the_releasing_worker() {
        let rt = pingora_runtime::Runtime::new_no_steal(4, "idle-watch");
        let handle = rt.get_handle().clone();
        let workers = handle.block_on(async {
            tokio::spawn(async { pingora_runtime::current_no_steal_handles().unwrap() })
                .await
                .unwrap()
        });
        assert_eq!(workers.len(), 4);
        let mut releasers = std::collections::HashSet::new();
        for round in 0..20 {
            let key = NEXT_KEY.fetch_add(1, Ordering::Relaxed);
            // Release from a different worker each round.
            let worker = workers[round % workers.len()].clone();
            let releasing = handle.block_on(async move {
                worker
                    .spawn(async move {
                        let (listener, peer) = origin().await;
                        let connector = TransportConnector::new(None).shared_only();
                        let stream = connector.new_stream(&peer).await.unwrap();
                        let _accepted = listener.accept().await.unwrap();
                        connector.release_stream(stream, key, None);
                        let releasing = std::thread::current().id();
                        let deadline = Instant::now() + Duration::from_secs(5);
                        while idle_watch_hook::thread_of(key).is_none() {
                            assert!(Instant::now() < deadline, "the watch never started");
                            tokio::time::sleep(Duration::from_millis(1)).await;
                        }
                        releasing
                    })
                    .await
                    .unwrap()
            });
            assert_eq!(
                idle_watch_hook::thread_of(key),
                Some(releasing),
                "round {round}: the watch left the releasing worker"
            );
            releasers.insert(releasing);
        }
        assert!(
            releasers.len() >= 2,
            "every release came from one worker: {releasers:?}"
        );
    }

    /// Runs `fut` as a task of a 4-thread no-steal runtime.
    fn on_no_steal<F>(fut: F)
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        let rt = pingora_runtime::Runtime::new_no_steal(4, "idle-watch");
        rt.get_handle()
            .block_on(async move { tokio::spawn(fut).await.unwrap() });
    }

    #[test]
    fn origin_close_evicts_the_pooled_connection() {
        on_no_steal(origin_close_evicts());
    }

    async fn origin_close_evicts() {
        let (listener_a, peer_a) = origin().await;
        let (listener_b, peer_b) = origin().await;
        let connector = TransportConnector::new(None).shared_only();
        let stream_a = connector.new_stream(&peer_a).await.unwrap();
        let (origin_a, _) = listener_a.accept().await.unwrap();
        let stream_b = connector.new_stream(&peer_b).await.unwrap();
        let (_origin_b, _) = listener_b.accept().await.unwrap();
        connector.release_stream(stream_a, peer_a.reuse_hash(), None);
        connector.release_stream(stream_b, peer_b.reuse_hash(), None);
        tokio::time::sleep(Duration::from_millis(100)).await;

        drop(origin_a);
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(
            connector
                .connection_pool
                .get(&peer_a.reuse_hash())
                .is_none(),
            "the closed connection is still pooled"
        );
        // Control: an open connection is still pooled.
        assert!(connector
            .connection_pool
            .get(&peer_b.reuse_hash())
            .is_some());
    }

    #[test]
    fn idle_timeout_is_honoured() {
        on_no_steal(idle_timeout_closes());
    }

    async fn idle_timeout_closes() {
        let (listener, peer) = origin().await;
        let connector = TransportConnector::new(None).shared_only();
        let stream = connector.new_stream(&peer).await.unwrap();
        let (mut origin_side, _) = listener.accept().await.unwrap();
        let start = Instant::now();
        connector.release_stream(stream, peer.reuse_hash(), Some(Duration::from_millis(200)));
        let mut buf = [0u8; 1];
        let n = timeout(Duration::from_secs(2), origin_side.read(&mut buf))
            .await
            .expect("the idle stream was never closed")
            .unwrap();
        assert_eq!(n, 0);
        assert!(start.elapsed() >= Duration::from_millis(180));
    }
}

#[cfg(all(test, unix))]
mod local_idle_tests {
    use std::time::{Duration, Instant};

    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;
    use tokio::time::{sleep, timeout};

    use super::*;
    use crate::upstreams::peer::{BasicPeer, Peer};

    const BOUND: Duration = Duration::from_secs(30);

    async fn origin() -> (TcpListener, BasicPeer) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer = BasicPeer::new(&listener.local_addr().unwrap().to_string());
        (listener, peer)
    }

    /// Runs `fut` as a task of a 4-thread no-steal runtime, and fails if it takes over `BOUND`.
    fn on_no_steal<F>(fut: F)
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        let rt = pingora_runtime::Runtime::new_no_steal(4, "local-idle");
        rt.get_handle().block_on(async move {
            timeout(BOUND, tokio::spawn(fut))
                .await
                .expect("the test timed out")
                .unwrap()
        });
    }

    fn connector_with_caps(per_key: usize, per_worker: usize) -> TransportConnector {
        let mut connector = TransportConnector::new(None);
        connector.local = Arc::new(LocalIdle::with_caps(
            per_key,
            per_worker,
            connector.unexpected_data_conn_count.clone(),
        ));
        connector
    }

    /// Connects to `peer` and returns the stream with the origin's end of it.
    async fn connect(
        connector: &TransportConnector,
        listener: &TcpListener,
        peer: &BasicPeer,
    ) -> (Stream, tokio::net::TcpStream) {
        let stream = connector.new_stream(peer).await.unwrap();
        let (origin_side, _) = listener.accept().await.unwrap();
        (stream, origin_side)
    }

    async fn shared_pool_holds(connector: &TransportConnector, key: u64) -> bool {
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if connector.connection_pool.get(&key).is_some() {
                return true;
            }
            sleep(Duration::from_millis(10)).await;
        }
        false
    }

    #[test]
    fn reuse_on_the_same_worker_spawns_no_task() {
        on_no_steal(async {
            let (listener, peer) = origin().await;
            let connector = TransportConnector::new(None);
            let key = peer.reuse_hash();
            let (mut stream, _origin_side) = connect(&connector, &listener, &peer).await;
            for _ in 0..50 {
                connector.release_stream(stream, key, None);
                stream = connector
                    .reused_stream(&peer)
                    .await
                    .expect("the released stream was not reused");
            }
            // A shared-pool release starts one watch task, which records its key.
            assert!(idle_watch_hook::thread_of(key).is_none());
        });
    }

    #[test]
    fn origin_closed_stream_is_never_returned_and_is_dropped() {
        on_no_steal(async {
            let (listener, peer) = origin().await;
            let connector = TransportConnector::new(None);
            let (stream, origin_side) = connect(&connector, &listener, &peer).await;
            connector.release_stream(stream, peer.reuse_hash(), None);
            assert_eq!(
                connector.local.len(),
                1,
                "the stream is not in the local list"
            );

            drop(origin_side);
            sleep(Duration::from_millis(300)).await;
            assert!(connector.reused_stream(&peer).await.is_none());
            assert_eq!(connector.local.len(), 0);
        });
    }

    #[test]
    fn origin_close_is_swept_without_a_request() {
        on_no_steal(async {
            let (listener, peer) = origin().await;
            let connector = TransportConnector::new(None);
            let (stream, origin_side) = connect(&connector, &listener, &peer).await;
            connector.release_stream(stream, peer.reuse_hash(), None);
            assert_eq!(connector.local.len(), 1);

            drop(origin_side);
            let deadline = Instant::now() + Duration::from_secs(5);
            while connector.local.len() != 0 {
                assert!(Instant::now() < deadline, "the closed stream was kept");
                sleep(Duration::from_millis(50)).await;
            }
        });
    }

    #[test]
    fn idle_timeout_evicts_from_the_local_list() {
        on_no_steal(async {
            let (listener, peer) = origin().await;
            let connector = TransportConnector::new(None);
            let (stream, mut origin_side) = connect(&connector, &listener, &peer).await;
            let start = Instant::now();
            connector.release_stream(stream, peer.reuse_hash(), Some(Duration::from_millis(200)));
            assert_eq!(connector.local.len(), 1);

            let mut buf = [0u8; 1];
            let n = timeout(Duration::from_secs(3), origin_side.read(&mut buf))
                .await
                .expect("the expired stream was never closed")
                .unwrap();
            assert_eq!(n, 0);
            assert!(start.elapsed() >= Duration::from_millis(180));
            assert_eq!(connector.local.len(), 0);
            assert!(connector.reused_stream(&peer).await.is_none());
        });
    }

    #[test]
    fn an_expired_stream_is_not_returned_before_the_sweep() {
        on_no_steal(async {
            let (listener, peer) = origin().await;
            let connector = TransportConnector::new(None);
            let (stream, _origin_side) = connect(&connector, &listener, &peer).await;
            connector.release_stream(stream, peer.reuse_hash(), Some(Duration::from_millis(50)));
            // Block the worker past the deadline so the sweep cannot run first.
            std::thread::sleep(Duration::from_millis(120));
            assert!(connector.reused_stream(&peer).await.is_none());
        });
    }

    #[test]
    fn per_key_cap_holds_and_the_rest_goes_to_the_shared_pool() {
        on_no_steal(async {
            let (listener, peer) = origin().await;
            let connector = connector_with_caps(2, 10);
            let key = peer.reuse_hash();
            let mut origin_sides = Vec::new();
            for _ in 0..3 {
                let (stream, side) = connect(&connector, &listener, &peer).await;
                origin_sides.push(side);
                connector.release_stream(stream, key, None);
            }
            assert_eq!(connector.local.len(), 2);
            // All three are still reusable: two locally, one through the shared pool.
            for _ in 0..3 {
                assert!(connector.reused_stream(&peer).await.is_some());
            }
            assert!(connector.reused_stream(&peer).await.is_none());
        });
    }

    #[test]
    fn per_worker_cap_holds_over_all_keys() {
        on_no_steal(async {
            let connector = connector_with_caps(8, 3);
            let mut kept = Vec::new();
            for _ in 0..4 {
                let (listener, peer) = origin().await;
                let (stream, side) = connect(&connector, &listener, &peer).await;
                connector.release_stream(stream, peer.reuse_hash(), None);
                kept.push((listener, peer, side));
            }
            assert_eq!(connector.local.len(), 3);
            let (_, last, _) = &kept[3];
            assert!(shared_pool_holds(&connector, last.reuse_hash()).await);
        });
    }

    #[test]
    fn a_zero_pool_size_keeps_nothing_locally() {
        on_no_steal(async {
            let (listener, peer) = origin().await;
            let connector = TransportConnector::new(Some(ConnectorOptions::new(0)));
            let (stream, _side) = connect(&connector, &listener, &peer).await;
            connector.release_stream(stream, peer.reuse_hash(), None);
            assert_eq!(connector.local.len(), 0);
        });
    }

    #[test]
    fn shared_pool_serves_when_the_local_list_is_empty() {
        on_no_steal(async {
            let (listener, peer) = origin().await;
            let connector = TransportConnector::new(None);
            let key = peer.reuse_hash();
            let (stream, _side) = connect(&connector, &listener, &peer).await;
            pool_stream(
                &connector.connection_pool,
                &tokio::runtime::Handle::current(),
                stream,
                key,
                None,
                &None,
            );
            assert_eq!(connector.local.len(), 0);
            assert!(connector.reused_stream(&peer).await.is_some());
        });
    }

    #[test]
    fn a_stream_released_on_another_worker_is_not_found_here() {
        let rt = pingora_runtime::Runtime::new_no_steal(4, "local-idle");
        let handle = rt.get_handle().clone();
        let workers = handle.block_on(async {
            tokio::spawn(async { pingora_runtime::current_no_steal_handles().unwrap() })
                .await
                .unwrap()
        });
        let (listener, peer) = handle.block_on(origin());
        let connector = Arc::new(TransportConnector::new(None));
        let key = peer.reuse_hash();
        let peer = Arc::new(peer);

        let (c, p) = (connector.clone(), peer.clone());
        let (side, home) = handle.block_on(async {
            timeout(
                BOUND,
                workers[0].spawn(async move {
                    let stream = c.new_stream(&*p).await.unwrap();
                    let (side, _) = listener.accept().await.unwrap();
                    c.release_stream(stream, key, None);
                    assert_eq!(c.local.len(), 1);
                    (side, std::thread::current().id())
                }),
            )
            .await
            .expect("the release timed out")
            .unwrap()
        });
        let (c, p) = (connector.clone(), peer.clone());
        handle.block_on(async {
            timeout(
                BOUND,
                workers[1].spawn(async move {
                    assert_ne!(std::thread::current().id(), home);
                    assert_eq!(c.local.len(), 0);
                    assert!(c.reused_stream(&*p).await.is_none());
                }),
            )
            .await
            .expect("the other worker timed out")
            .unwrap()
        });
        let (c, p) = (connector, peer);
        handle.block_on(async {
            timeout(
                BOUND,
                workers[0].spawn(async move {
                    assert!(c.reused_stream(&*p).await.is_some());
                }),
            )
            .await
            .expect("the home worker timed out")
            .unwrap()
        });
        drop(side);
    }

    #[test]
    fn a_huge_idle_timeout_does_not_panic_and_the_stream_is_reusable() {
        on_no_steal(async {
            let (listener, peer) = origin().await;
            let connector = TransportConnector::new(None);
            let (stream, _side) = connect(&connector, &listener, &peer).await;
            connector.release_stream(stream, peer.reuse_hash(), Some(Duration::MAX));
            assert_eq!(connector.local.len(), 1);
            assert!(connector.reused_stream(&peer).await.is_some());
        });
    }

    #[test]
    fn a_stream_for_another_address_is_never_returned() {
        on_no_steal(async {
            let (listener_a, peer_a) = origin().await;
            let (_listener_b, peer_b) = origin().await;
            let connector = TransportConnector::new(None);
            let (stream, _side) = connect(&connector, &listener_a, &peer_a).await;
            // Released under the key of B although it is connected to A: a key collision.
            connector.release_stream(stream, peer_b.reuse_hash(), None);
            assert_eq!(connector.local.len(), 1);
            assert!(connector.reused_stream(&peer_b).await.is_none());
            assert_eq!(connector.local.len(), 0);
        });
    }

    #[test]
    fn a_connector_that_queued_requests_keeps_the_shared_pool() {
        on_no_steal(async {
            let (listener, peer) = origin().await;
            let connector = TransportConnector::new(None);
            connector.admission.mark_queued();
            let (stream, _side) = connect(&connector, &listener, &peer).await;
            connector.release_stream(stream, peer.reuse_hash(), None);
            assert_eq!(connector.local.len(), 0);
            assert!(shared_pool_holds(&connector, peer.reuse_hash()).await);
        });
    }

    #[test]
    fn local_streams_close_when_the_runtime_shuts_down() {
        let rt = pingora_runtime::Runtime::new_no_steal(2, "local-idle");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let peer = BasicPeer::new(&listener.local_addr().unwrap().to_string());
        let origin = std::thread::spawn(move || {
            use std::io::Read;
            let (mut conn, _) = listener.accept().unwrap();
            conn.set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            let mut b = [0u8; 1];
            matches!(conn.read(&mut b), Ok(0))
        });
        let connector = rt.get_handle().block_on(async {
            tokio::spawn(async move {
                let connector = TransportConnector::new(None);
                let stream = connector.new_stream(&peer).await.unwrap();
                connector.release_stream(stream, peer.reuse_hash(), None);
                assert_eq!(connector.local.len(), 1);
                connector
            })
            .await
            .unwrap()
        });
        rt.shutdown_timeout(Duration::from_secs(2));
        // The connector outlives its runtime, so only the shutdown can close the stream.
        assert!(origin.join().unwrap(), "origin saw no EOF after shutdown");
        drop(connector);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn steal_mode_never_uses_the_local_list() {
        let (listener, peer) = origin().await;
        let connector = TransportConnector::new(None);
        let key = peer.reuse_hash();
        let (stream, _side) = connect(&connector, &listener, &peer).await;
        connector.release_stream(stream, key, None);
        assert_eq!(connector.local.len(), 0);
        assert!(shared_pool_holds(&connector, key).await);
    }
}
