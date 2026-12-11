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

//! A worker-local first level in front of the shared idle pool.
//!
//! Only a worker of a no-steal runtime uses it. A released stream goes into a list that belongs
//! to that worker, and the worker's next request for the same reuse hash takes it from there: no
//! task, no mutex and no oneshot, so no cross-thread wake. A stream that does not fit, and a
//! request that finds nothing, use the shared pool as before.

use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use crate::protocols::Stream;
use crate::upstreams::peer::Peer;

use super::{stream_matches_peer, test_reusable_stream};

/// Streams one worker keeps idle for one reuse hash.
pub(super) const MAX_PER_KEY: usize = 8;
/// Streams one worker keeps idle over all reuse hashes, capped by the shared pool's size. It is
/// no total limit: idle streams of a connector add up to `pool_size + workers × min(32, pool_size)`.
pub(super) const MAX_PER_WORKER: usize = 32;
/// The longest a worker leaves its list unchecked. A stream the origin closed is dropped by the
/// next check at the latest.
const SWEEP_INTERVAL: Duration = Duration::from_secs(1);

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

/// The settings of one connector's worker-local lists. The lists are in thread-local storage.
pub(super) struct LocalIdle {
    id: u64,
    per_key: usize,
    per_worker: usize,
    unexpected_data_conn_count: Arc<AtomicU64>,
}

struct Entry {
    stream: Stream,
    deadline: Option<Instant>,
}

struct WorkerList {
    id: u64,
    by_key: HashMap<u64, VecDeque<Entry>>,
    total: usize,
    sweeping: bool,
}

thread_local! {
    /// The lists of this thread, one per connector that released a stream on it. A std
    /// `thread_local!` drops them when the thread exits.
    static LISTS: RefCell<Vec<WorkerList>> = const { RefCell::new(Vec::new()) };
}

impl LocalIdle {
    pub(super) fn new(pool_size: usize, unexpected_data_conn_count: Arc<AtomicU64>) -> Self {
        Self::with_caps(
            MAX_PER_KEY,
            MAX_PER_WORKER.min(pool_size),
            unexpected_data_conn_count,
        )
    }

    pub(super) fn with_caps(
        per_key: usize,
        per_worker: usize,
        unexpected_data_conn_count: Arc<AtomicU64>,
    ) -> Self {
        LocalIdle {
            id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
            per_key,
            per_worker,
            unexpected_data_conn_count,
        }
    }

    /// Keeps `stream` in this worker's list. Gives it back when it does not fit, or when there is
    /// no runtime to sweep the list on.
    pub(super) fn put(
        self: &Arc<Self>,
        stream: Stream,
        key: u64,
        idle_timeout: Option<Duration>,
    ) -> Result<(), Stream> {
        if self.per_key == 0 || self.per_worker == 0 {
            return Err(stream);
        }
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return Err(stream);
        };
        let deadline = idle_timeout.and_then(|t| Instant::now().checked_add(t));
        let (placed, start_sweeper) = LISTS.with(|lists| {
            let mut lists = lists.borrow_mut();
            let list = match lists.iter().position(|l| l.id == self.id) {
                Some(at) => &mut lists[at],
                None => {
                    lists.push(WorkerList {
                        id: self.id,
                        by_key: HashMap::new(),
                        total: 0,
                        sweeping: false,
                    });
                    lists.last_mut().expect("just pushed")
                }
            };
            let queue = list.by_key.entry(key).or_default();
            if queue.len() >= self.per_key || list.total >= self.per_worker {
                let empty = queue.is_empty();
                if empty {
                    list.by_key.remove(&key);
                }
                return (Some(stream), false);
            }
            queue.push_back(Entry { stream, deadline });
            list.total += 1;
            let start = !list.sweeping;
            list.sweeping = true;
            (None, start)
        });
        if let Some(stream) = placed {
            return Err(stream);
        }
        if start_sweeper {
            runtime.spawn(sweep(Arc::downgrade(self)));
        }
        Ok(())
    }

    /// Takes the newest stream of this worker's list for `peer` that is still usable.
    pub(super) fn take<P: Peer>(&self, peer: &P) -> Option<Stream> {
        let key = peer.reuse_hash();
        loop {
            let entry = LISTS.with(|lists| {
                let mut lists = lists.borrow_mut();
                let list = lists.iter_mut().find(|l| l.id == self.id)?;
                let queue = list.by_key.get_mut(&key)?;
                let entry = queue.pop_back();
                if queue.is_empty() {
                    list.by_key.remove(&key);
                }
                if entry.is_some() {
                    list.total -= 1;
                }
                entry
            })?;
            let Entry {
                mut stream,
                deadline,
            } = entry;
            if deadline.is_some_and(|d| d <= Instant::now()) {
                continue;
            }
            if test_reusable_stream(&mut stream, &self.unexpected_data_conn_count)
                && stream_matches_peer(&stream, peer)
            {
                return Some(stream);
            }
        }
    }

    /// Drops the expired and the closed streams of this worker's list. Returns when to look
    /// again, or `None` when the list is empty.
    fn sweep_once(&self) -> Option<Duration> {
        let now = Instant::now();
        let taken = LISTS.with(|lists| {
            let mut lists = lists.borrow_mut();
            let at = lists.iter().position(|l| l.id == self.id)?;
            let list = &mut lists[at];
            Some(std::mem::take(&mut list.by_key))
        });
        let mut keep: HashMap<u64, VecDeque<Entry>> = HashMap::new();
        let mut next = SWEEP_INTERVAL;
        for (key, queue) in taken.unwrap_or_default() {
            for mut entry in queue {
                match entry.deadline {
                    Some(d) if d <= now => continue,
                    Some(d) => next = next.min(d - now),
                    None => {}
                }
                if test_reusable_stream(&mut entry.stream, &self.unexpected_data_conn_count) {
                    keep.entry(key).or_default().push_back(entry);
                }
            }
        }
        LISTS.with(|lists| {
            let mut lists = lists.borrow_mut();
            let at = lists.iter().position(|l| l.id == self.id)?;
            let list = &mut lists[at];
            // Streams released during the sweep are not possible: this runs without an await.
            list.total = keep.values().map(VecDeque::len).sum();
            list.by_key = keep;
            if list.total == 0 {
                lists.swap_remove(at);
                return None;
            }
            Some(next.max(Duration::from_millis(1)))
        })
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        LISTS.with(|lists| {
            lists
                .borrow()
                .iter()
                .find(|l| l.id == self.id)
                .map_or(0, |l| l.total)
        })
    }
}

/// Empties this worker's list of one connector when dropped.
struct ClearOnDrop(u64);

impl Drop for ClearOnDrop {
    fn drop(&mut self) {
        let removed = LISTS
            .try_with(|lists| {
                let mut lists = lists.borrow_mut();
                lists
                    .iter()
                    .position(|l| l.id == self.0)
                    .map(|at| lists.swap_remove(at))
            })
            .ok()
            .flatten();
        drop(removed);
    }
}

/// Checks the list of the worker it runs on until the list is empty. It ends with the connector,
/// and its drop at runtime shutdown closes the list's streams.
async fn sweep(local: Weak<LocalIdle>) {
    let id = match local.upgrade() {
        Some(local) => local.id,
        None => return,
    };
    let _clear = ClearOnDrop(id);
    loop {
        let Some(wait) = local.upgrade().and_then(|local| local.sweep_once()) else {
            return;
        };
        tokio::time::sleep(wait).await;
    }
}
