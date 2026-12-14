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

//! Construction and drop of the boxed connection future returned by
//! `ServerApp::process_new` for an `HttpServerApp` whose future is large.
//! The future is never polled.

use std::hint::black_box;
use std::sync::Arc;

use criterion::{criterion_group, criterion_main, Criterion};
use pingora_core::apps::{HttpServerApp, ReusedHttpStream, ServerApp};
use pingora_core::protocols::http::ServerSession;
use pingora_core::protocols::Stream;
use pingora_core::server::ShutdownWatch;
use tokio::sync::watch;
use tokio_test::io::Builder;

const BIG: usize = 12 * 1024;

struct BigApp;

impl HttpServerApp for BigApp {
    async fn process_new_http(
        self: &Arc<Self>,
        _session: ServerSession,
        _shutdown: &ShutdownWatch,
    ) -> Option<ReusedHttpStream> {
        let mut big = [0u8; BIG];
        tokio::task::yield_now().await;
        big[BIG - 1] = 1;
        black_box(&big);
        None
    }
}

fn process_new_box(c: &mut Criterion) {
    let app = Arc::new(BigApp);
    let (_tx, shutdown) = watch::channel(false);
    c.bench_function("process_new_construct_and_drop_12k", |b| {
        b.iter(|| {
            let stream: Stream = Box::new(Builder::new().build());
            let fut = ServerApp::process_new(black_box(&app), stream, black_box(&shutdown));
            drop(black_box(fut));
        })
    });
}

criterion_group!(benches, process_new_box);
criterion_main!(benches);
