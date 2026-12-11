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

//! Measures `sanitize_h1_upstream_request` on request shapes with and without hop-by-hop headers.
//!
//! `h1_browser_13` carries `Connection: keep-alive` and so always takes the full sanitising
//! path; it is the control for the arms that carry no hop-by-hop header.

use criterion::{criterion_group, criterion_main, BatchSize, Criterion};
use pingora_core::upstreams::peer::HttpUpstreamRequestPolicy;
use pingora_http::RequestHeader;
use pingora_proxy::bench_internals::sanitize_upstream_request;
use std::hint::black_box;

fn request(headers: &[(String, String)]) -> RequestHeader {
    let mut req = RequestHeader::build("GET", b"/", Some(headers.len())).unwrap();
    req.set_version(http::Version::HTTP_11);
    for (name, value) in headers {
        req.append_header(name.clone(), value.clone()).unwrap();
    }
    req
}

fn pairs(list: &[(&str, &str)]) -> Vec<(String, String)> {
    list.iter()
        .map(|(n, v)| (n.to_string(), v.to_string()))
        .collect()
}

fn arms() -> Vec<(&'static str, RequestHeader)> {
    let oha_3 = pairs(&[
        ("Host", "127.0.0.1:8080"),
        ("User-Agent", "oha"),
        ("Accept", "*/*"),
    ]);
    let h2_browser_12 = pairs(&[
        ("Host", "www.example.com"),
        (
            "User-Agent",
            "Mozilla/5.0 (X11; Linux x86_64) Firefox/133.0",
        ),
        ("Accept", "text/html,application/xhtml+xml;q=0.9,*/*;q=0.8"),
        ("Accept-Language", "en-US,en;q=0.5"),
        ("Accept-Encoding", "gzip, deflate, br"),
        ("Referer", "https://www.example.com/"),
        ("Cookie", "session=abcdef0123456789; theme=dark"),
        ("Sec-Fetch-Dest", "document"),
        ("Sec-Fetch-Mode", "navigate"),
        ("Sec-Fetch-Site", "same-origin"),
        ("Upgrade-Insecure-Requests", "1"),
        ("Priority", "u=0, i"),
    ]);
    let mut h1_browser_13 = h2_browser_12.clone();
    h1_browser_13.push(("Connection".to_string(), "keep-alive".to_string()));
    let many_40: Vec<(String, String)> = (0..40)
        .map(|i| (format!("X-Custom-Header-{i}"), format!("value-{i}")))
        .collect();
    vec![
        ("oha_3", request(&oha_3)),
        ("h2_browser_12", request(&h2_browser_12)),
        ("h1_browser_13", request(&h1_browser_13)),
        ("many_40", request(&many_40)),
    ]
}

fn bench_sanitize(c: &mut Criterion) {
    let policy = HttpUpstreamRequestPolicy::standard();
    let mut group = c.benchmark_group("sanitize_upstream_request");
    for (name, req) in arms() {
        group.bench_function(name, |b| {
            b.iter_batched(
                || req.clone(),
                |mut r| {
                    sanitize_upstream_request(&mut r, black_box(policy), true).unwrap();
                    r
                },
                BatchSize::SmallInput,
            )
        });
    }
    group.finish();
}

criterion_group!(benches, bench_sanitize);
criterion_main!(benches);
