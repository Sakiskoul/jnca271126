use enr::{k256::ecdsa::SigningKey, Enr};
use rand::rngs::OsRng;
use std::net::Ipv4Addr;
use std::str::FromStr;

const MAINNET_BOOTNODE: &str = "enr:-Ku4QImhMc1z8yCiNJ1TyUxdcfNucje3BGwEHzodEZUan8PherEo4sF7pPHPSIB1NNuSg5fZy7qFsjmUKs2ea1Whi0EBh2F0dG5ldHOIAAAAAAAAAACEZXRoMpD1pf1CAAAAAP__________gmlkgnY0gmlwhBLf22SJc2VjcDI1NmsxoQOVphkDqal4QzPMksc5wnpuC3gvSC8AfbFOnZY_On34wIN1ZHCCIyg";

fn build(seq: u64, extra: &[(&str, Vec<u8>)]) -> Result<Enr<SigningKey>, enr::Error> {
    let key = SigningKey::random(&mut OsRng);
    let mut builder = Enr::builder();
    builder.ip4(Ipv4Addr::new(203, 0, 113, 7));
    builder.udp4(30303);
    builder.tcp4(30303);
    builder.seq(seq);
    for (k, v) in extra {
        builder.add_value(k, v);
    }
    builder.build(&key)
}

fn main() {

    let minimal = build(1, &[]).expect("minimal record builds");
    println!("minimal record");
    println!("  encoded bytes      {}", minimal.size());
    println!("  node id            0x{}", hex::encode(minimal.node_id().raw()));
    println!("  within 300-cap     {}", minimal.size() <= 300);
    println!("  signature verifies {}", minimal.verify());

    let loaded = build(3, &[("eth2", vec![0u8; 16]), ("attnets", vec![0u8; 8])])
        .expect("consensus-profile record builds");
    println!("consensus-profile record");
    println!("  encoded bytes      {}", loaded.size());
    println!("  within 300-cap     {}", loaded.size() <= 300);

    let real: Enr<SigningKey> = Enr::from_str(MAINNET_BOOTNODE)
        .expect("mainnet record parses");
    println!("mainnet bootstrap record");
    println!("  encoded bytes      {}", real.size());
    println!("  signature verifies {}", real.verify());
    println!("  node id            0x{}", hex::encode(real.node_id().raw()));

    let attempt = build(1, &[("pqsig", vec![0u8; 2420])]);
    match attempt {
        Ok(e) => println!("record with ML-DSA-44-sized field built at {} bytes", e.size()),
        Err(err) => println!("record with ML-DSA-44-sized field refused at build: {:?}", err),
    }
}
