use criterion::{criterion_group, criterion_main, Criterion, Throughput};
use logs2llm_core::{Analyzer, Config};

#[path = "../crates/logs2llm-core/examples/gen_log.rs"]
#[allow(dead_code)]
mod gen_log;

fn pipeline(c: &mut Criterion) {
    let mut log = Vec::new();
    gen_log::mixed(&mut log, 10_000_000).unwrap();
    let mut g = c.benchmark_group("pipeline");
    g.throughput(Throughput::Bytes(log.len() as u64)).sample_size(20);
    g.bench_function("mixed_10mb", |b| {
        b.iter(|| {
            let mut a = Analyzer::new(Config::default());
            a.feed(&log[..]).unwrap();
            a.finish()
        })
    });
    g.finish();
}

criterion_group!(benches, pipeline);
criterion_main!(benches);
