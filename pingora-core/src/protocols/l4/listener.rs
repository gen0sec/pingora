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

//! Listeners

use std::io;
#[cfg(unix)]
use std::os::unix::io::{AsFd, AsRawFd};
#[cfg(windows)]
use std::os::windows::io::AsRawSocket;
use tokio::net::TcpListener;
#[cfg(unix)]
use tokio::net::UnixListener;

use crate::protocols::digest::{GetSocketDigest, SocketDigest};
use crate::protocols::l4::stream::Stream;

/// The type for generic listener for both TCP and Unix domain socket
#[derive(Debug)]
pub enum Listener {
    Tcp(TcpListener),
    #[cfg(unix)]
    Unix(UnixListener),
}

impl From<TcpListener> for Listener {
    fn from(s: TcpListener) -> Self {
        Self::Tcp(s)
    }
}

#[cfg(unix)]
impl From<UnixListener> for Listener {
    fn from(s: UnixListener) -> Self {
        Self::Unix(s)
    }
}

#[cfg(unix)]
impl AsRawFd for Listener {
    fn as_raw_fd(&self) -> std::os::unix::io::RawFd {
        match &self {
            Self::Tcp(l) => l.as_raw_fd(),
            Self::Unix(l) => l.as_raw_fd(),
        }
    }
}

#[cfg(windows)]
impl AsRawSocket for Listener {
    fn as_raw_socket(&self) -> std::os::windows::io::RawSocket {
        match &self {
            Self::Tcp(l) => l.as_raw_socket(),
        }
    }
}

impl Listener {
    /// Return the local address this listener is bound to.
    ///
    /// For TCP listeners this is the resolved address (including the
    /// OS-assigned port when the listener was bound to port 0).
    /// Returns `None` for non-TCP listeners (e.g. Unix domain sockets).
    #[cfg(test)]
    pub fn local_addr(&self) -> Option<std::net::SocketAddr> {
        match self {
            Self::Tcp(l) => l.local_addr().ok(),
            #[cfg(unix)]
            Self::Unix(_) => None,
        }
    }

    /// Duplicate the listening socket and register the duplicate with the current tokio runtime.
    ///
    /// The duplicate shares the original's listening socket, so a connection is accepted by
    /// exactly one of them. It is close-on-exec. It MUST be called from within a tokio runtime.
    #[cfg(unix)]
    pub(crate) fn clone_for_current_runtime(&self) -> io::Result<Listener> {
        match self {
            Self::Tcp(l) => {
                let std_l = std::net::TcpListener::from(l.as_fd().try_clone_to_owned()?);
                std_l.set_nonblocking(true)?;
                TcpListener::from_std(std_l).map(Listener::Tcp)
            }
            Self::Unix(l) => {
                let std_l = std::os::unix::net::UnixListener::from(l.as_fd().try_clone_to_owned()?);
                std_l.set_nonblocking(true)?;
                UnixListener::from_std(std_l).map(Listener::Unix)
            }
        }
    }

    /// Accept a connection from the listening endpoint
    pub async fn accept(&self) -> io::Result<Stream> {
        match &self {
            Self::Tcp(l) => l.accept().await.map(|(stream, peer_addr)| {
                let mut s: Stream = stream.into();
                #[cfg(unix)]
                let digest = SocketDigest::from_raw_fd(s.as_raw_fd());
                #[cfg(windows)]
                let digest = SocketDigest::from_raw_socket(s.as_raw_socket());
                digest
                    .peer_addr
                    .set(Some(peer_addr.into()))
                    .expect("newly created OnceCell must be empty");
                s.set_socket_digest(digest);
                // TODO: if listening on a specific bind address, we could save
                // an extra syscall looking up the local_addr later if we can pass
                // and init it in the socket digest here
                s
            }),
            #[cfg(unix)]
            Self::Unix(l) => l.accept().await.map(|(stream, peer_addr)| {
                let mut s: Stream = stream.into();
                let digest = SocketDigest::from_raw_fd(s.as_raw_fd());
                // note: if unnamed/abstract UDS, it will be `None`
                // (see TryFrom<tokio::net::unix::SocketAddr>)
                let addr = peer_addr.try_into().ok();
                digest
                    .peer_addr
                    .set(addr)
                    .expect("newly created OnceCell must be empty");
                s.set_socket_digest(digest);
                s
            }),
        }
    }
}

#[cfg(all(test, unix))]
mod test {
    use super::*;
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpStream;

    fn close_on_exec(fd: &impl AsRawFd) -> bool {
        let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) };
        assert!(flags >= 0);
        flags & libc::FD_CLOEXEC != 0
    }

    #[tokio::test]
    async fn a_cloned_listener_accepts_on_the_same_socket() {
        let original: Listener = TcpListener::bind("127.0.0.1:0").await.unwrap().into();
        let addr = original.local_addr().unwrap();
        let clone = original.clone_for_current_runtime().unwrap();

        assert_eq!(clone.local_addr(), Some(addr));
        assert_ne!(clone.as_raw_fd(), original.as_raw_fd());
        assert!(close_on_exec(&clone));

        let mut client = TcpStream::connect(addr).await.unwrap();
        client.write_all(b"x").await.unwrap();
        let accepted = clone.accept().await.unwrap();
        assert!(accepted.get_socket_digest().is_some());

        // The original stays registered and accepts after the clone is gone.
        drop(clone);
        let _client = TcpStream::connect(addr).await.unwrap();
        original.accept().await.unwrap();
    }

    #[tokio::test]
    async fn a_cloned_unix_listener_accepts_on_the_same_socket() {
        let dir = std::env::temp_dir().join(format!("pingora-clone-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("l.sock");
        let original: Listener = UnixListener::bind(&path).unwrap().into();
        let clone = original.clone_for_current_runtime().unwrap();
        assert!(close_on_exec(&clone));

        let _client = tokio::net::UnixStream::connect(&path).await.unwrap();
        clone.accept().await.unwrap();

        drop(clone);
        let _client = tokio::net::UnixStream::connect(&path).await.unwrap();
        original.accept().await.unwrap();
        drop(original);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
