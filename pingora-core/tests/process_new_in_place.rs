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

//! `ServerApp::process_new` for an `HttpServerApp` must allocate the connection
//! future before building it, so the future is never materialised on the stack.
//!
//! The check needs optimised code: a debug build keeps the temporary on the
//! stack either way, so the test is ignored there.

use std::alloc::{GlobalAlloc, Layout, System};
use std::hint::black_box;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use pingora_core::apps::{HttpServerApp, ReusedHttpStream, ServerApp};
use pingora_core::protocols::http::ServerSession;
use pingora_core::protocols::Stream;
use tokio::sync::watch;
use tokio_test::io::Builder;

const BIG: usize = 16 * 1024;

static ARMED: AtomicUsize = AtomicUsize::new(0);
static SEEN: AtomicUsize = AtomicUsize::new(0);
static HOOK_SP: AtomicUsize = AtomicUsize::new(0);

struct Probe;

#[inline(never)]
fn stack_pointer() -> usize {
    let marker = 0u8;
    black_box(&marker) as *const u8 as usize
}

unsafe impl GlobalAlloc for Probe {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if layout.size() >= BIG && ARMED.load(Ordering::Relaxed) == 1 {
            SEEN.fetch_add(1, Ordering::Relaxed);
            HOOK_SP.store(stack_pointer(), Ordering::Relaxed);
        }
        System.alloc(layout)
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        System.dealloc(ptr, layout)
    }
}

#[global_allocator]
static ALLOC: Probe = Probe;

struct BigApp;

impl HttpServerApp for BigApp {
    async fn process_new_http(
        self: &Arc<Self>,
        _session: ServerSession,
        _shutdown: &pingora_core::server::ShutdownWatch,
    ) -> Option<ReusedHttpStream> {
        let mut big = [0u8; BIG];
        tokio::task::yield_now().await;
        big[BIG - 1] = 1;
        black_box(&big);
        None
    }
}

/// Builds the future without polling it. Its frame holds anything the call
/// builds on the stack, so the caller measures from its own frame.
#[inline(never)]
fn build_and_drop(app: &Arc<BigApp>, shutdown: &watch::Receiver<bool>) {
    let stream: Stream = Box::new(Builder::new().build());
    ARMED.store(1, Ordering::Relaxed);
    let fut = ServerApp::process_new(app, stream, shutdown);
    ARMED.store(0, Ordering::Relaxed);
    drop(black_box(fut));
}

#[test]
#[cfg_attr(debug_assertions, ignore = "needs an optimised build")]
fn connection_future_is_not_built_on_the_stack() {
    let app = Arc::new(BigApp);
    let (_tx, shutdown) = watch::channel(false);
    let caller_local = 0u8;
    let top = black_box(&caller_local) as *const u8 as usize;
    build_and_drop(&app, &shutdown);

    assert_eq!(
        SEEN.load(Ordering::Relaxed),
        1,
        "the boxed future should be allocated exactly once"
    );
    let depth = top.saturating_sub(HOOK_SP.load(Ordering::Relaxed));
    assert!(
        depth < 8 * 1024,
        "the future was allocated {depth} bytes below the caller; \
         it was built on the stack before the allocation"
    );
}
