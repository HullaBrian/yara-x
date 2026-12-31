//! Prints every region found in a trace, and the rules that matched in them.
//!
//! ```text
//! cargo run --release -p yara-x-ttd --example regions -- rules.yar sample.run [RUNTIME_DIR]
//! ```
use std::time::Instant;

use yara_x_ttd::TraceScanner;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let (Some(rules), Some(trace)) = (args.next(), args.next()) else {
        return Err("usage: regions <RULES> <TRACE> [RUNTIME_DIR]".into());
    };

    let rules = yara_x::compile(std::fs::read_to_string(rules)?.as_str())?;
    let runtime = args.next();
    let start = Instant::now();
    let mut scanner = TraceScanner::new(&rules);

    if let Some(runtime) = runtime {
        scanner.runtime(runtime);
    }

    let report = scanner
        .on_log(|level, msg| eprintln!("{level:?}: {msg}"))
        .scan(trace)?;

    for region in &report.regions {
        println!(
            "{:#x} size={:#x} exec={} image={} alloc={} freed={} writes={} scans={}",
            region.base,
            region.size,
            region.is_executable(),
            region.is_image,
            region.allocated_at,
            region.freed_at.map_or("-".to_owned(), |p| p.to_string()),
            region.writes,
            region.scans
        );
        for rule in &region.rules {
            println!(
                "    {} @ {} in {} scan(s)",
                rule.identifier, rule.first_seen, rule.scans
            );
        }
    }

    eprintln!("done in {:?}", start.elapsed());
    Ok(())
}
