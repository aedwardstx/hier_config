//! Process-wide parallel batch scheduling helpers shared across control-plane
//! and dataplane compilation passes.

static TEST_PARALLEL_THRESHOLD: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

/// Sets a process-wide parallel-worker threshold override for testing fleet
/// parallel fast paths on small topologies (pass `0` to restore default `64`).
pub fn set_test_parallel_threshold(threshold: usize) {
    TEST_PARALLEL_THRESHOLD.store(threshold, std::sync::atomic::Ordering::Relaxed);
}

/// Returns the worker count to spawn for a parallel batch of `item_count` items.
pub fn parallel_worker_count(item_count: usize) -> usize {
    let override_min = TEST_PARALLEL_THRESHOLD.load(std::sync::atomic::Ordering::Relaxed);
    let min_items = if override_min > 0 { override_min } else { 64 };
    if item_count < min_items {
        return 1;
    }
    let cpus = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
    let divisor = if override_min > 0 { 1 } else { 16 };
    cpus.min((item_count / divisor).max(1)).max(1)
}

/// Evaluates `chunk_fn` over `items`, splitting across `workers` scoped threads when `workers > 1`.
pub fn parallel_chunk_flat_map<T: Sync, R: Send>(
    items: &[T],
    workers: usize,
    chunk_fn: impl Fn(&[T]) -> Vec<R> + Sync,
) -> Vec<R> {
    if workers <= 1 || items.len() <= 1 {
        return chunk_fn(items);
    }
    let chunk_size = items.len().div_ceil(workers);
    let chunk_fn = &chunk_fn;
    std::thread::scope(|s| {
        let handles: Vec<_> = items
            .chunks(chunk_size)
            .map(|chunk| s.spawn(move || chunk_fn(chunk)))
            .collect();
        let mut all = Vec::with_capacity(items.len());
        for h in handles {
            all.extend(h.join().unwrap_or_else(|e| std::panic::resume_unwind(e)));
        }
        all
    })
}
