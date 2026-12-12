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

//! Measures the cost of dispatching one `ProxyHttp` hook whose body holds `N` bytes of state
//! across an await point.
//!
//! The arms differ in how much state the hook keeps. A boxed hook future pays one allocation of
//! that size per call; an unboxed one carries the state in the caller's future instead. Each arm
//! prints the size of the future the hook returns: 16 bytes for a boxed future, the state size
//! for an unboxed one.

use async_trait::async_trait;
use criterion::{criterion_group, criterion_main, Criterion};
use pingora_core::protocols::Stream;
use pingora_core::upstreams::peer::HttpPeer;
use pingora_error::Result;
use pingora_proxy::{ProxyHttp, Session};
use std::future::Future;
use std::hint::black_box;

struct Probe<const N: usize>;

#[async_trait]
impl<const N: usize> ProxyHttp for Probe<N> {
    type CTX = ();

    fn new_ctx(&self) -> Self::CTX {}

    async fn upstream_peer(
        &self,
        _session: &mut Session,
        _ctx: &mut Self::CTX,
    ) -> Result<Box<HttpPeer>> {
        unreachable!("the bench calls request_filter only")
    }

    async fn request_filter(&self, _session: &mut Session, _ctx: &mut Self::CTX) -> Result<bool> {
        let held = [0u8; N];
        std::future::ready(()).await;
        black_box(&held);
        Ok(false)
    }
}

fn size_of_future<F: Future>(_fut: &F) -> usize {
    std::mem::size_of::<F>()
}

fn session() -> Session {
    let (server, _client) = tokio::io::duplex(64);
    // the client half is dropped; the hook never touches the stream
    Session::new_h1(Box::new(server) as Stream)
}

fn arm<const N: usize>(c: &mut Criterion, rt: &tokio::runtime::Runtime) {
    let probe = Probe::<N>;
    let mut session = session();
    let mut ctx = ();
    let size = size_of_future(&probe.request_filter(&mut session, &mut ctx));
    println!("hook_dispatch/held_{N}: hook future is {size} bytes");
    c.bench_function(&format!("hook_dispatch/held_{N}"), |b| {
        b.iter(|| {
            rt.block_on(async {
                black_box(probe.request_filter(&mut session, &mut ctx).await).unwrap()
            })
        })
    });
}

fn hook_dispatch(c: &mut Criterion) {
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    arm::<0>(c, &rt);
    arm::<2048>(c, &rt);
    arm::<9728>(c, &rt);
}

criterion_group!(benches, hook_dispatch);
criterion_main!(benches);
