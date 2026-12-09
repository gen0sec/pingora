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

//! One release followed by one reuse of an upstream stream on a loopback pair,
//! on three runtime flavours.

use std::net::TcpListener;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use criterion::{criterion_group, criterion_main, Criterion};
use pingora_core::connectors::TransportConnector;
use pingora_core::upstreams::peer::{BasicPeer, Peer};

const WORKERS: usize = 4;

/// Releases whose stream was not found again, and the releases made.
/// A miss opens a new connection, and that time is included in the arm.
static MISSES: AtomicU64 = AtomicU64::new(0);
static RELEASES: AtomicU64 = AtomicU64::new(0);

fn report(arm: &str) {
    eprintln!(
        "{arm}: {} reuse misses in {} releases",
        MISSES.swap(0, Ordering::Relaxed),
        RELEASES.swap(0, Ordering::Relaxed)
    );
}

/// An origin that accepts connections and keeps them open for the life of the process.
fn spawn_origin() -> BasicPeer {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let peer = BasicPeer::new(&listener.local_addr().unwrap().to_string());
    std::thread::spawn(move || {
        let mut held = Vec::new();
        while let Ok((conn, _)) = listener.accept() {
            held.push(conn);
        }
    });
    peer
}

async fn release_and_reuse(peer: &BasicPeer, iters: u64) -> Duration {
    let connector = TransportConnector::new(None);
    let key = peer.reuse_hash();
    let mut stream = connector.new_stream(peer).await.unwrap();
    let start = Instant::now();
    for _ in 0..iters {
        connector.release_stream(stream, key, None);
        RELEASES.fetch_add(1, Ordering::Relaxed);
        stream = match connector.reused_stream(peer).await {
            Some(s) => s,
            None => {
                MISSES.fetch_add(1, Ordering::Relaxed);
                connector.new_stream(peer).await.unwrap()
            }
        };
    }
    start.elapsed()
}

fn bench_connector_reuse(c: &mut Criterion) {
    let peer = spawn_origin();

    // The loop runs inside the runtime under test. Criterion's thread only waits for it.
    let driver = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    let current_thread = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    c.bench_function("release_reuse/current_thread", |b| {
        b.iter_custom(|iters| current_thread.block_on(release_and_reuse(&peer, iters)))
    });
    report("current_thread");

    let steal = pingora_runtime::Runtime::new_steal(WORKERS, "bench-steal");
    c.bench_function("release_reuse/work_stealing_4", |b| {
        b.iter_custom(|iters| {
            let peer = peer.clone();
            driver
                .block_on(
                    steal
                        .get_handle()
                        .spawn(async move { release_and_reuse(&peer, iters).await }),
                )
                .unwrap()
        })
    });
    report("work_stealing_4");

    let no_steal = pingora_runtime::Runtime::new_no_steal(WORKERS, "bench-nosteal");
    c.bench_function("release_reuse/no_steal_4", |b| {
        b.iter_custom(|iters| {
            let peer = peer.clone();
            driver
                .block_on(
                    no_steal
                        .get_handle()
                        .spawn(async move { release_and_reuse(&peer, iters).await }),
                )
                .unwrap()
        })
    });
    report("no_steal_4");
}

criterion_group!(benches, bench_connector_reuse);
criterion_main!(benches);
