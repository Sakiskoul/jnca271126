use discv5::enr::{CombinedKey, NodeId};
use discv5::{ConfigBuilder, Discv5, Enr, Event, ListenConfig};
use std::io::Write;
use std::net::{Ipv4Addr, SocketAddr};
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

fn key_from_hex(h: &str) -> CombinedKey {
    let mut b = hex::decode(h).expect("key hex");
    CombinedKey::secp256k1_from_bytes(&mut b).expect("secp256k1 key")
}

fn build_enr(key: &CombinedKey, ip: Option<Ipv4Addr>, port: u16, seq: u64) -> Enr {
    let mut b = Enr::builder();
    if let Some(ip) = ip {
        b.ip4(ip);
        b.udp4(port);
    }
    b.seq(seq);
    b.build(key).expect("enr")
}

fn node(key: CombinedKey, enr: Enr, port: u16) -> Discv5 {
    let mut c = ConfigBuilder::new(ListenConfig::Ipv4 { ip: Ipv4Addr::UNSPECIFIED, port });
    c.request_timeout(Duration::from_secs(2));
    c.request_retries(1);
    c.query_timeout(Duration::from_secs(30));
    Discv5::new(enr, key, c.build()).expect("discv5")
}

fn lines(path: &str) -> Vec<Vec<String>> {
    std::fs::read_to_string(path)
        .expect("spec")
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| l.split_whitespace().map(|s| s.to_string()).collect())
        .collect()
}

fn mode_enrs(spec: &str) {
    for f in lines(spec) {
        let key = key_from_hex(&f[0]);
        let ip = Ipv4Addr::from_str(&f[1]).expect("ip");
        let enr = build_enr(&key, Some(ip), f[2].parse().unwrap(), f[3].parse().unwrap());
        println!("{}", enr.to_base64());
    }
}

async fn mode_honest(spec: &str, run_s: u64, refresh_s: u64) {
    let mut nodes = Vec::new();
    for f in lines(spec) {
        let key = key_from_hex(&f[0]);
        let ip = Ipv4Addr::from_str(&f[1]).expect("ip");
        let port: u16 = f[2].parse().unwrap();
        let enr = build_enr(&key, Some(ip), port, f[3].parse().unwrap());
        let mut n = node(key, enr, port);
        if f[4] != "-" {
            for p in f[4].split(',') {
                let _ = n.add_enr(Enr::from_str(p).expect("peer enr"));
            }
        }
        n.start().await.expect("start");
        nodes.push(Arc::new(n));
    }
    println!("honest nodes started: {}", nodes.len());
    let deadline = Instant::now() + Duration::from_secs(run_s);
    let count = nodes.len() as u64;
    for (i, n) in nodes.iter().enumerate() {
        let n = n.clone();
        let offset = refresh_s * 1000 * i as u64 / count.max(1);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(offset)).await;
            loop {
                let _ = tokio::time::timeout(Duration::from_secs(40), n.find_node(NodeId::random())).await;
                tokio::time::sleep(Duration::from_secs(refresh_s)).await;
            }
        });
    }
    while Instant::now() < deadline {
        tokio::time::sleep(Duration::from_secs(30)).await;
        let sizes: Vec<usize> = nodes.iter().map(|n| n.table_entries_enr().len()).collect();
        let mean = sizes.iter().sum::<usize>() as f64 / sizes.len().max(1) as f64;
        println!("table mean {:.1} min {} max {}", mean,
                 sizes.iter().min().unwrap_or(&0), sizes.iter().max().unwrap_or(&0));
    }
    std::process::exit(0);
}

async fn mode_adversary(spec: &str, run_s: u64) {
    let mut enrs = Vec::new();
    let mut parts = Vec::new();
    for f in lines(spec) {
        let group = f[0].clone();
        let key = key_from_hex(&f[1]);
        let ip = Ipv4Addr::from_str(&f[2]).expect("ip");
        let port: u16 = f[3].parse().unwrap();
        let enr = build_enr(&key, Some(ip), port, f[4].parse().unwrap());
        enrs.push((group.clone(), enr.clone()));
        parts.push((group, key, enr, port));
    }
    let mut nodes = Vec::new();
    for (i, (group, key, enr, port)) in parts.into_iter().enumerate() {
        let mut n = node(key, enr, port);
        for (j, (g, other)) in enrs.iter().enumerate() {
            if i != j && *g == group {
                let _ = n.add_enr(other.clone());
            }
        }
        n.start().await.expect("start");
        nodes.push(n);
    }
    println!("adversarial nodes started: {}", nodes.len());
    tokio::time::sleep(Duration::from_secs(run_s)).await;
    std::process::exit(0);
}

async fn mode_join(spec: &str, lookups: usize, out: &str) {
    let spec = lines(spec);
    let key = key_from_hex(&spec[0][0]);
    let port: u16 = spec[0][1].parse().unwrap();
    let enr = build_enr(&key, None, port, 1);
    let mut n = node(key, enr, port);
    let mut report = Vec::new();
    for (i, f) in spec[1..].iter().enumerate() {
        let ok = n.add_enr(Enr::from_str(&f[1]).expect("boot enr")).is_ok();
        report.push(format!("added {} {}", i, if ok { "ok" } else { "err" }));
    }
    n.start().await.expect("start");
    let sessions: Arc<Mutex<Vec<(String, SocketAddr, u128)>>> = Arc::new(Mutex::new(Vec::new()));
    let t0 = Instant::now();
    let mut events = n.event_stream().await.expect("events");
    let sink = sessions.clone();
    tokio::spawn(async move {
        while let Some(ev) = events.recv().await {
            if let Event::SessionEstablished(enr, socket) = ev {
                let id = hex::encode(enr.node_id().raw());
                sink.lock().unwrap().push((id, socket, t0.elapsed().as_millis()));
            }
        }
    });
    for i in 0..lookups {
        let start = Instant::now();
        let found = match tokio::time::timeout(Duration::from_secs(40),
                                               n.find_node(NodeId::random())).await {
            Ok(Ok(v)) => v.len() as i64,
            _ => -1,
        };
        report.push(format!("lookup {} {} {}", i, found, start.elapsed().as_millis()));
    }
    tokio::time::sleep(Duration::from_secs(2)).await;
    for (id, socket, ms) in sessions.lock().unwrap().iter() {
        report.push(format!("session {} {} {}", id, socket, ms));
    }
    for e in n.table_entries_enr() {
        let sock = match (e.ip4(), e.udp4()) {
            (Some(ip), Some(p)) => format!("{}:{}", ip, p),
            _ => "-".to_string(),
        };
        report.push(format!("table {} {}", hex::encode(e.node_id().raw()), sock));
    }
    n.shutdown();
    let mut f = std::fs::File::create(out).expect("out");
    for l in &report {
        writeln!(f, "{}", l).unwrap();
    }
    println!("{} lookups, {} sessions", lookups, sessions.lock().unwrap().len());
    std::process::exit(0);
}

#[tokio::main]
async fn main() {
    let a: Vec<String> = std::env::args().collect();
    match a.get(1).map(|s| s.as_str()) {
        Some("enrs") => mode_enrs(&a[2]),
        Some("honest") => mode_honest(&a[2], a[3].parse().unwrap(), a[4].parse().unwrap()).await,
        Some("adversary") => mode_adversary(&a[2], a[3].parse().unwrap()).await,
        Some("join") => mode_join(&a[2], a[3].parse().unwrap(), &a[4]).await,
        _ => {
            eprintln!("usage: boot_probe enrs|honest|adversary|join ...");
            std::process::exit(2);
        }
    }
}
