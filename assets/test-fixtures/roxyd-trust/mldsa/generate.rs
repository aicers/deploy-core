//! Rebuilds public test keys; copy to examples/ temporarily and run with cargo.
use aws_lc_rs::encoding::AsRawBytes;
use aws_lc_rs::signature::{ML_DSA_87_SIGNING, PqdsaKeyPair};

fn tlv(tag: u8, bytes: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if bytes.len() < 128 {
        out.push(u8::try_from(bytes.len()).expect("the length is below 128"));
    } else {
        out.push(0x82);
        out.extend(
            u16::try_from(bytes.len())
                .expect("every ML-DSA fixture is smaller than 64 KiB")
                .to_be_bytes(),
        );
    }
    out.extend(bytes);
    out
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let key = PqdsaKeyPair::from_seed(&ML_DSA_87_SIGNING, &[42; 32])?;
    let raw = key.private_key().as_raw_bytes()?;
    let algorithm = tlv(0x30, &[6, 9, 0x60, 0x86, 0x48, 1, 0x65, 3, 4, 3, 19]);
    let expanded = tlv(4, raw.as_ref());
    let both = tlv(0x30, &[tlv(4, &[42; 32]), expanded.clone()].concat());
    let inconsistent = tlv(0x30, &[tlv(4, &[43; 32]), expanded.clone()].concat());
    let base = std::path::Path::new("assets/test-fixtures/roxyd-trust/mldsa");
    std::fs::write(base.join("seed.der"), key.to_pkcs8v1()?.as_ref())?;
    for (name, private) in [
        ("expanded.der", expanded),
        ("both.der", both),
        ("inconsistent.der", inconsistent),
    ] {
        let doc = tlv(
            0x30,
            &[vec![2, 1, 0], algorithm.clone(), tlv(4, &private)].concat(),
        );
        std::fs::write(base.join(name), doc)?;
    }
    Ok(())
}
