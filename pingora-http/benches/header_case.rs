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

use criterion::{criterion_group, criterion_main, BatchSize, Criterion};
use pingora_http::RequestHeader;
use std::hint::black_box;

const OHA_3: &[(&str, &str)] = &[
    ("Host", "example.com"),
    ("User-Agent", "oha"),
    ("Accept", "*/*"),
];

const BROWSER_12: &[(&str, &str)] = &[
    ("Host", "example.com"),
    ("Connection", "keep-alive"),
    ("Cache-Control", "max-age=0"),
    ("Upgrade-Insecure-Requests", "1"),
    (
        "User-Agent",
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36",
    ),
    ("Accept", "text/html,application/xhtml+xml,*/*;q=0.8"),
    ("Sec-Fetch-Site", "none"),
    ("Sec-Fetch-Mode", "navigate"),
    ("Sec-Fetch-User", "?1"),
    ("Sec-Fetch-Dest", "document"),
    ("Accept-Encoding", "gzip, deflate, br"),
    ("Accept-Language", "en-US,en;q=0.9"),
];

fn many_40() -> Vec<(String, String)> {
    (0..40)
        .map(|i| (format!("X-Header-{i}"), format!("value-{i}")))
        .collect()
}

fn dup_256() -> Vec<(String, String)> {
    (0..256)
        .map(|i| {
            let name = if i % 2 == 0 { "X-Dup" } else { "x-DUP" };
            (name.to_string(), format!("value-{i}"))
        })
        .collect()
}

fn header_sets() -> Vec<(&'static str, Vec<(String, String)>)> {
    let own = |s: &[(&str, &str)]| {
        s.iter()
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .collect::<Vec<_>>()
    };
    vec![
        ("oha_3", own(OHA_3)),
        ("browser_12", own(BROWSER_12)),
        ("many_40", many_40()),
        ("dup_256", dup_256()),
    ]
}

fn parse(set: &[(String, String)]) -> RequestHeader {
    let mut req = RequestHeader::build("GET", b"/", Some(set.len())).unwrap();
    for (name, value) in set {
        req.append_header(name.clone(), value.as_str()).unwrap();
    }
    req
}

fn bench_header_case(c: &mut Criterion) {
    for (label, set) in header_sets() {
        let mut group = c.benchmark_group(format!("header_case/{label}"));
        let first = set[0].0.clone();

        group.bench_function("parse", |b| b.iter(|| black_box(parse(black_box(&set)))));

        let req = parse(&set);
        group.bench_function("clone", |b| b.iter(|| black_box(black_box(&req).clone())));

        group.bench_function("insert_existing", |b| {
            b.iter_batched(
                || req.clone(),
                |mut r| {
                    r.insert_header(first.to_ascii_lowercase(), "replaced")
                        .unwrap();
                    r
                },
                BatchSize::SmallInput,
            )
        });

        let mut buf: Vec<u8> = Vec::with_capacity(16 * 1024);
        group.bench_function("to_wire", |b| {
            b.iter(|| {
                buf.clear();
                black_box(&req).header_to_h1_wire(&mut buf);
                black_box(buf.len())
            })
        });
        group.finish();
    }
}

criterion_group!(benches, bench_header_case);
criterion_main!(benches);
