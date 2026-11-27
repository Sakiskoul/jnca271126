use discv5::enr::CombinedKey;
use discv5::Enr;
use discv5::{ConfigBuilder, Discv5, ListenConfig};
use std::net::Ipv4Addr;
use std::time::Duration;

fn make_node(port: u16) -> (Discv5, Enr) {
    let ip = Ipv4Addr::LOCALHOST;
    let key = CombinedKey::generate_secp256k1();
    let enr = Enr::builder().ip4(ip).udp4(port).build(&key).unwrap();
    let mut builder = ConfigBuilder::new(ListenConfig::Ipv4 { ip, port });

    builder.request_timeout(Duration::from_millis(1500));
    builder.request_retries(1);
    let config = builder.build();
    let node = Discv5::new(enr.clone(), key, config).unwrap();
    (node, enr)
}

async fn run_once(base: u16) -> Option<(f64, usize, usize, usize)> {
    let (mut victim, victim_enr) = make_node(base);
    victim.start().await.ok()?;

    let mut planted = Vec::new();
    let mut planted_nodes = Vec::new();
    for i in 1..=64u16 {
        let (mut n, enr) = make_node(base + 100 + i);
        if n.start().await.is_err() {
            continue;
        }
        if victim.add_enr(enr.clone()).is_ok() {
            planted.push(enr);
        }
        planted_nodes.push(n);
    }

    tokio::time::sleep(Duration::from_secs(2)).await;
    let table = victim.table_entries_enr();
    let table_ids: std::collections::HashSet<_> =
        table.iter().map(|e| e.node_id()).collect();

    let victim_id = victim_enr.node_id();
    let mut occupied: Vec<u64> = table
        .iter()
        .map(|e| log2_distance(&victim_id.raw(), &e.node_id().raw()))
        .filter(|&d| d > 0)
        .collect();
    occupied.sort_unstable();
    occupied.dedup();

    let (mut adversary, _adv_enr) = make_node(base + 1);
    adversary.start().await.ok()?;
    tokio::time::sleep(Duration::from_secs(1)).await;

    let mut recovered = std::collections::HashSet::new();
    let mut queries = 0usize;
    for sweep in 0..3 {
        for &d in &occupied {
            queries += 1;
            if let Ok(Ok(enrs)) = tokio::time::timeout(
                Duration::from_secs(4),
                adversary.find_node_designated_peer(victim_enr.clone(), vec![d]),
            )
            .await
            {
                for e in enrs {
                    recovered.insert(e.node_id());
                }
            }
            tokio::time::sleep(Duration::from_millis(800)).await;
        }

        if sweep == 0 && recovered.is_empty() {
            return None;
        }
    }

    let hits = recovered.intersection(&table_ids).count();
    for n in planted_nodes.iter_mut() {
        n.shutdown();
    }
    adversary.shutdown();
    victim.shutdown();
    if hits == 0 {
        return None;
    }
    Some((
        hits as f64 / table_ids.len().max(1) as f64,
        queries,
        occupied.len(),
        table_ids.len(),
    ))
}

#[tokio::main]
async fn main() {

    let attempts = 20u16;
    let mut healthy = Vec::new();
    let mut established = 0usize;
    for attempt in 0..attempts {
        let base = 20000 + attempt * 200;
        match run_once(base).await {
            Some((fraction, queries, distances, table_size)) => {
                established += 1;
                println!(
                    "attempt {}: {:.1}% of {} records, {} queries, {} distances",
                    attempt, fraction * 100.0, table_size, queries, distances
                );
                if fraction >= 0.25 {
                    healthy.push(fraction);
                }
            }
            None => println!("attempt {}: no session", attempt),
        }
    }

    if healthy.is_empty() {
        eprintln!("no healthy-session run in {} attempts", attempts);
        std::process::exit(1);
    }
    healthy.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let n = healthy.len();
    let median = healthy[n / 2];
    let max = *healthy.last().unwrap();
    let mean = healthy.iter().sum::<f64>() / n as f64;
    println!("---");
    println!("{} of {} attempts established a session", established, attempts);
    println!("{} runs kept a healthy session", n);
    println!("RESULT healthy_runs={}", n);
    println!("RESULT recon_median={:.4}", median);
    println!("RESULT recon_mean={:.4}", mean);
    println!("RESULT recon_max={:.4}", max);
}

fn log2_distance(a: &[u8; 32], b: &[u8; 32]) -> u64 {
    for i in 0..32 {
        let x = a[i] ^ b[i];
        if x != 0 {
            return (256 - (i * 8) - x.leading_zeros() as usize) as u64;
        }
    }
    0
}
