use crate::country::CountryPolicy;
use crate::pool::{select_exit, VerifiedExit};
use crate::proxy::{ProxyCandidate, ProxyScheme};

fn exit(host: &str, country: &str) -> VerifiedExit {
    VerifiedExit {
        candidate: ProxyCandidate {
            scheme: ProxyScheme::Http,
            host: host.to_owned(),
            port: 8080,
            credentials: None,
        },
        country: country.parse().expect("country"),
        ip: host.parse().expect("ip"),
    }
}

#[test]
fn random_seragam_per_negara_dan_seed_deterministik() {
    let exits = vec![
        exit("10.0.0.1", "DE"),
        exit("10.0.0.2", "DE"),
        exit("10.0.0.3", "US"),
    ];
    let first = CountryPolicy::new(Some("random"))
        .expect("policy")
        .with_seed(42);
    let second = CountryPolicy::new(Some("random"))
        .expect("policy")
        .with_seed(42);
    assert_eq!(
        select_exit(&exits, &first).map(|exit| exit.ip),
        select_exit(&exits, &second).map(|exit| exit.ip)
    );
    let countries = (0..30)
        .filter_map(|seed| {
            CountryPolicy::new(Some("random"))
                .ok()
                .and_then(|policy| select_exit(&exits, &policy.with_seed(seed)))
                .map(|exit| exit.country.to_string())
        })
        .collect::<std::collections::BTreeSet<_>>();
    assert!(countries.contains("DE"));
    assert!(countries.contains("US"));
}

#[test]
fn random_memilih_negara_bukan_berbobot_jumlah_proxy() {
    let exits = vec![
        exit("10.0.0.1", "DE"),
        exit("10.0.0.2", "DE"),
        exit("10.0.0.3", "US"),
    ];
    let mut germany = 0_usize;
    for seed in 0..200 {
        let policy = CountryPolicy::new(Some("random"))
            .expect("policy")
            .with_seed(seed);
        let selected = select_exit(&exits, &policy).expect("exit");
        if selected.country.as_str() == "DE" {
            germany = germany.saturating_add(1);
        }
    }
    assert!(
        (70..=130).contains(&germany),
        "DE harus sekitar separuh hasil, bukan dua pertiga seperti bobot proxy: {germany}/200"
    );
}
