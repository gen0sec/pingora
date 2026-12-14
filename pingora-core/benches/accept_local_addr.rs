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

//! The first `local_addr()` read on a stream the listener has just accepted.
//!
//! A connection is made and accepted outside the timing, by a service on its own runtime. The
//! application times the one read and sends the duration back. A listener bound to a specific
//! address hands the digest its address at accept. A wildcard listener does not, so its first
//! read is a `getsockname` call.

#[cfg(unix)]
mod bench {
    use std::net::TcpListener;
    use std::sync::mpsc;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use async_trait::async_trait;
    use criterion::Criterion;
    use pingora_core::apps::ServerApp;
    use pingora_core::protocols::Stream;
    use pingora_core::server::ShutdownWatch;
    use pingora_core::services::listening::Service;
    use pingora_core::services::Service as _;

    struct TimeRead(Mutex<mpsc::Sender<Duration>>);

    #[async_trait]
    impl ServerApp for TimeRead {
        async fn process_new(
            self: &Arc<Self>,
            session: Stream,
            _shutdown: &ShutdownWatch,
        ) -> Option<Stream> {
            let digest = session.get_socket_digest().unwrap();
            let start = Instant::now();
            let addr = std::hint::black_box(digest.local_addr());
            let took = start.elapsed();
            assert!(addr.is_some());
            let _ = self.0.lock().unwrap().send(took);
            None
        }
    }

    struct Rig {
        addr: String,
        results: mpsc::Receiver<Duration>,
        _runtime: tokio::runtime::Runtime,
        _shutdown: tokio::sync::watch::Sender<bool>,
    }

    fn free_port() -> u16 {
        TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    fn start(bind: &str, connect: &str) -> Rig {
        let port = free_port();
        let bind = format!("{bind}:{port}");
        let (tx, results) = mpsc::channel();
        let mut service = Service::new("accept_local_addr".to_string(), TimeRead(Mutex::new(tx)));
        service.add_tcp(&bind);
        let (shutdown_tx, shutdown) = tokio::sync::watch::channel(false);
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        runtime.spawn(async move {
            service.start_service(None, shutdown, 1).await;
        });
        let addr = format!("{connect}:{port}");
        for _ in 0..200 {
            if std::net::TcpStream::connect(&addr).is_ok() {
                // The probe connection reports a duration of its own.
                results.recv_timeout(Duration::from_secs(5)).unwrap();
                return Rig {
                    addr,
                    results,
                    _runtime: runtime,
                    _shutdown: shutdown_tx,
                };
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("listener did not come up on {addr}");
    }

    fn time_reads(rig: &Rig, iters: u64) -> Duration {
        let mut total = Duration::ZERO;
        for _ in 0..iters {
            let _client = std::net::TcpStream::connect(&rig.addr).unwrap();
            total += rig.results.recv_timeout(Duration::from_secs(5)).unwrap();
        }
        total
    }

    pub fn run(c: &mut Criterion) {
        let specific = start("127.0.0.1", "127.0.0.1");
        c.bench_function("first_local_addr/specific_bind", |b| {
            b.iter_custom(|iters| time_reads(&specific, iters))
        });
        let wildcard = start("0.0.0.0", "127.0.0.1");
        c.bench_function("first_local_addr/wildcard_bind", |b| {
            b.iter_custom(|iters| time_reads(&wildcard, iters))
        });
    }
}

#[cfg(unix)]
criterion::criterion_group!(benches, bench::run);
#[cfg(unix)]
criterion::criterion_main!(benches);

#[cfg(not(unix))]
fn main() {}
